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
//! - Peer selection (beta.5+ Tag Options,
//!   `protocol/wireguard/peer.go`) + reF1nd mixed mode
//!   (beta.6-reF1nd.1, `allowed_ips` retained, no
//!   deprecation): without any `allowed_ips` the first
//!   peer owns the default stack and every later peer
//!   gets its own inner stack forced to that peer. With
//!   any explicit `allowed_ips` (explicit mode) there is
//!   no implicit default route: peers with `allowed_ips`
//!   join the primary cryptokey table, peers without it
//!   must carry a tag and act as pure tag-selected
//!   outbound peers, and a peer with both gets an
//!   outbound-only peer stack (no forwarder: unsolicited
//!   inbound from outside its `allowed_ips` drops, while
//!   in-range inbound lands on the primary stack).
//!   Selection is a parameterized reference
//!   `{"tag": ..., "peer": ...}` (derived endpoint
//!   sharing this device). Peer stacks are created
//!   eagerly at start (reF1nd: lazily on demand).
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
//! - `system: true` bridges a real Linux TUN interface
//!   (`name`, MTU, addresses, connected route; no auto-route
//!   upstream) alongside the inner stack (EP2,
//!   `crate::system_device`); non-Linux errors explicitly at
//!   start. `name` alone is accepted (no-op without a system
//!   interface, as official).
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
//!   the same no-op as official and with `system: true` it
//!   enables IFF_VNET_HDR/TUNSETOFFLOAD on the TUN device.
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
//! - `workers` sizes the encryption/decryption worker pools
//!   (wireguard-go `device.NewDevice` workers: 0 = GOMAXPROCS,
//!   here available parallelism; negative is an explicit
//!   start error instead of upstream's WaitGroup panic, and
//!   the count is capped at 256 as a resource bound). Each
//!   peer is pinned to one encryption and one decryption
//!   worker shard, so per-peer packet order is preserved
//!   while different peers encrypt/decrypt in parallel on a
//!   `workers`-thread runtime; encapsulation and
//!   decapsulation of the same peer serialize on the peer
//!   lock because gotatun's `Tunn` is `&mut` (its own device
//!   layer likewise serializes per peer behind a Mutex).
//!   Queue-full packets drop (TCP retransmits), as with the
//!   inner stack's packet_out channel.

use crate::on_demand::{OnDemandController, OnDemandLease};
use crate::stack::{nat_behavior, start_stack, Forwarder, StackHandle, StackOptions};
use adapter::{DialContext, FlowPort, PacketConn};
use bytes::BytesMut;
use common::UdpAddr;
use common::WireGuardOptions;
use common::{msg, BoxStream, CoreError};
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{PresharedKey, Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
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

/// Inner flow key (protocol, src, src port/id, dst, dst
/// port/id) for reply-to-stack dispatch in mixed mode: a
/// peer with both allowed_ips and tag is reachable from
/// the primary stack and its outbound-only peer stack, so
/// replies must return to the stack that sent the flow.
type FlowKey = (u8, IpAddr, u16, IpAddr, u16);

fn flow_key(packet: &[u8]) -> Option<FlowKey> {
    let (proto, src, dst, payload) = match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            (
                packet[9],
                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?),
                IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?),
                &packet[ihl..],
            )
        }
        6 if packet.len() >= 40 => (
            packet[6],
            IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?),
            IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?),
            &packet[40..],
        ),
        _ => return None,
    };
    let (sport, dport) = match proto {
        6 | 17 if payload.len() >= 4 => (
            u16::from_be_bytes([payload[0], payload[1]]),
            u16::from_be_bytes([payload[2], payload[3]]),
        ),
        1 | 58 if payload.len() >= 6 => {
            let id = u16::from_be_bytes([payload[4], payload[5]]);
            (id, id)
        }
        _ => (0, 0),
    };
    Some((proto, src, sport, dst, dport))
}

fn wg_bytes(kind: WgKind) -> Vec<u8> {
    Packet::from(kind).as_ref().to_vec()
}

fn key32(s: &str) -> Option<[u8; 32]> {
    common::base64_decode_strict(s)?.try_into().ok()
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
    /// New peer-selection mode, non-first peer: no
    /// cryptokey source filter (the peer owns its stack;
    /// official peer AllowedIPs is empty and inbound
    /// packets go straight to the peer stack).
    accept_any_source: bool,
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
        generation: u64,
        peer: usize,
        src: Option<SocketAddr>,
        data: Vec<u8>,
    },
    UpdatePeerEndpoint {
        peer: usize,
        endpoint: SocketAddr,
    },
}

/// All peer views share the same transport. A watch update cancels a
/// blocked recv and serializes socket changes on its owning runtime.
struct DeviceSocket {
    requested: SocketAddr,
    live: tokio::sync::RwLock<Option<UdpSocket>>,
}

impl DeviceSocket {
    async fn open(addr: SocketAddr) -> std::io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            requested: addr,
            live: tokio::sync::RwLock::new(Some(net::bind_udp(addr).await?)),
        }))
    }
    async fn rebind(&self) -> std::io::Result<()> {
        let mut live = self.live.write().await;
        // Fixed ports require dropping the old fd first. For ephemeral
        // binds retain it until the new protected socket is ready.
        if self.requested.port() != 0 {
            *live = None;
        }
        *live = Some(net::bind_udp(self.requested).await?);
        Ok(())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let live = self.live.read().await;
        match &*live {
            Some(s) => s.recv_from(buf).await,
            None => std::future::pending().await,
        }
    }
    async fn send_to(&self, data: &[u8], dst: SocketAddr) {
        if let Some(socket) = self.live.read().await.as_ref() {
            let _ = socket.send_to(data, dst).await;
        }
    }
}

struct TransportBinding {
    changes: tokio::sync::watch::Receiver<bool>,
    dialer: common::DialerOptions,
    detour: Option<String>,
    tag: String,
    commands: mpsc::Sender<Cmd>,
    pumps: Vec<tokio::task::AbortHandle>,
    generation: u64,
}

impl Drop for TransportBinding {
    fn drop(&mut self) {
        for pump in self.pumps.drain(..) {
            pump.abort();
        }
    }
}

impl TransportBinding {
    fn pump(&mut self, index: usize, conn: Arc<PacketConn>) {
        let cmd_tx = self.commands.clone();
        let generation = self.generation;
        self.pumps.push(
            runtime::spawn_scoped(async move {
                while let Ok((src, data)) = conn.recv_from().await {
                    let src = src
                        .host
                        .parse::<IpAddr>()
                        .ok()
                        .map(|ip| SocketAddr::new(ip, src.port));
                    if cmd_tx
                        .send(Cmd::Datagram {
                            generation,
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
            })
            .abort_handle(),
        );
    }

    async fn rebind(&mut self, shared: &Shared) -> Result<(), CoreError> {
        if let Some(socket) = &shared.socket {
            net::with_dialer_options(self.dialer.clone(), socket.rebind()).await?;
            return Ok(());
        }
        let Some(detour) = &self.detour else {
            return Err(msg("missing wireguard detour"));
        };
        let mut replacements = Vec::with_capacity(shared.peers.len());
        for peer in &shared.peers {
            let addr = peer
                .lock()
                .unwrap()
                .endpoint_addr
                .clone()
                .ok_or_else(|| msg("missing wireguard detour address"))?;
            let conn = net::with_dialer_options(
                self.dialer.clone(),
                shared.engine.listen_packet_detour(detour, &addr, &self.tag),
            )
            .await?;
            replacements.push(Arc::new(conn));
        }
        // Keep the old set if any dial failed. Queued datagrams from
        // retired pumps cannot enter the new receive path.
        if self.changes.has_changed().unwrap_or(true) {
            return Ok(());
        }
        self.generation = self.generation.wrapping_add(1);
        for pump in self.pumps.drain(..) {
            pump.abort();
        }
        for (index, conn) in replacements.into_iter().enumerate() {
            shared.peers[index].lock().unwrap().detour_conn = Some(conn.clone());
            self.pump(index, conn);
        }
        Ok(())
    }
}

pub struct WgEndpoint {
    network: tokio::sync::watch::Sender<bool>,
    tag: String,
    handle: Arc<StackHandle>,
    addresses: Vec<IpAddr>,
    allowed_ips: Vec<(u128, u32, bool)>,
    on_demand: Arc<OnDemandController>,
    /// Peer-selection views by peer tag (beta.5+ Tag
    /// Options): each shares this device/transport and
    /// dials through that peer's own inner stack
    /// (official protocol/wireguard/peer.go peerStack).
    /// Empty on the views themselves.
    peer_views: std::collections::HashMap<String, Arc<WgEndpoint>>,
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
    fn send_batch<'a>(
        &'a self,
        packets: &'a [(UdpAddr, Vec<u8>)],
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        self.inner.send_batch(packets)
    }
    fn recv_batch<'a>(
        &'a self,
        max: usize,
    ) -> adapter::BoxFuture<'a, Result<Vec<(UdpAddr, Vec<u8>)>, CoreError>> {
        self.inner.recv_batch(max)
    }
    fn try_recv_from(&self) -> Option<Result<(UdpAddr, Vec<u8>), CoreError>> {
        self.inner.try_recv_from()
    }
}

impl WgEndpoint {
    /// Only the base endpoint is registered with the engine. Repeated
    /// online notifications are meaningful even when the flag is unchanged.
    pub fn interface_updated(&self, paused: bool) {
        self.network.send_replace(paused);
    }

    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// Derived peer-selection endpoint for a peer tag
    /// (`{"tag": <endpoint>, "peer": <tag>}` reference);
    /// None when the peer tag is unknown.
    pub fn peer_endpoint(&self, peer_tag: &str) -> Option<Arc<WgEndpoint>> {
        self.peer_views.get(peer_tag).cloned()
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
    fn set_keep_idle_connections(&self, keep: bool) {
        self.on_demand.set_keep_idle_connections(keep);
    }
}

pub async fn start_endpoint(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: WireGuardOptions,
) -> Result<Arc<WgEndpoint>, CoreError> {
    let workers = resolve_workers(options.workers)
        .map_err(|error| msg(format!("wireguard endpoint {tag}: {error}")))?;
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
            let ips = engine
                .resolve_server(&peer.address, options.domain_resolver.as_ref(), &tag)
                .await
                .unwrap_or_default();
            (
                ips.first().map(|ip| SocketAddr::new(*ip, peer.port)),
                ips.first()
                    .map(|ip| UdpAddr::new(ip.to_string(), peer.port)),
            )
        };
        peers.push(Peer {
            tunn,
            // Effective prefixes: explicit mode = configured
            // list (empty for tag-only peers); otherwise the
            // first peer = default route, later peers own a
            // stack with no cryptokey filter.
            allowed_ips: options
                .effective_allowed_ips(index)
                .iter()
                .map(|p| {
                    common::parse_cidr(p)
                        .ok_or_else(|| msg(format!("wireguard: invalid allowed_ips prefix: {p}")))
                })
                .collect::<Result<Vec<_>, _>>()?,
            accept_any_source: if options.explicit_routing() {
                // Tag-only peers accept any source on their
                // own stack; allowed+tag peers accept
                // out-of-range sources only as replies on
                // their outbound-only stack (routed there
                // in run_dec_job). Allowed untagged peers
                // keep the cryptokey source filter.
                !peer.allowed_ips_set || !peer.tag.is_empty()
            } else {
                index > 0
            },
            reserved,
            endpoint,
            detour_conn: None,
            endpoint_addr,
        });
    }

    // Transport: detour packet connections, or one UDP socket bound
    // to listen_port (0 = ephemeral).
    let socket = if let Some(detour) = &options.detour {
        for peer in peers.iter_mut() {
            let Some(addr) = peer.endpoint_addr.clone() else {
                return Err(msg(format!(
                    "wireguard endpoint {tag}: detour requires peer address"
                )));
            };
            let conn = Box::pin(engine.listen_packet_detour(detour, &addr, &tag)).await?;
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
        Some(DeviceSocket::open(bind).await?)
    };

    let addresses: Vec<IpAddr> = options
        .address
        .iter()
        .filter_map(|p| p.split_once('/').and_then(|(a, _)| a.parse().ok()))
        .collect();
    let udp_timeout = options
        .udp_timeout
        .as_deref()
        .and_then(common::parse_duration)
        .unwrap_or(std::time::Duration::from_secs(5 * 60));
    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(1024);
    if options.detour.is_none() {
        for (index, address, port) in domain_peers {
            let engine = engine.clone();
            let cmd_tx = cmd_tx.clone();
            let tag = tag.clone();
            let resolver = options.domain_resolver.clone();
            runtime::spawn_scoped(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let ips = engine
                        .resolve_server(&address, resolver.as_ref(), &tag)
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
    let (network, changes) = tokio::sync::watch::channel(false);
    let mut binding = TransportBinding {
        changes,
        dialer: net::current_dialer_options(),
        detour: options.detour.clone(),
        tag: tag.clone(),
        commands: cmd_tx,
        pumps: Vec::new(),
        generation: 0,
    };
    for (index, peer) in peers.iter().enumerate() {
        if let Some(conn) = &peer.detour_conn {
            binding.pump(index, conn.clone());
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
    // Stacks: index 0 is the primary stack. Without
    // allowed_ips every peer gets its own stack (peer 0
    // is the primary). In explicit/mixed mode the primary
    // stack cryptokey-routes among allowed_ips peers and
    // every tagged peer additionally gets its own stack
    // forced to that peer; a peer with both allowed_ips
    // and tag gets no forwarder (outbound-only: replies
    // land there, unsolicited inbound drops). Packet-out
    // channels merge into one (stack index, packet)
    // channel; decapsulated packets route back by peer
    // (and source range for allowed+tag peers).
    let explicit = options.explicit_routing();
    struct StackSpec {
        tag: String,
        forced_peer: Option<usize>,
        forwarder: bool,
    }
    let mut specs: Vec<StackSpec> = vec![StackSpec {
        tag: tag.clone(),
        forced_peer: None,
        forwarder: true,
    }];
    // Peer index -> its tag-selected stack, when it has one.
    let mut peer_stack: Vec<Option<usize>> = vec![None; peers.len()];
    if explicit {
        for (index, peer) in options.peers.iter().enumerate() {
            if peer.tag.is_empty() {
                continue;
            }
            peer_stack[index] = Some(specs.len());
            specs.push(StackSpec {
                tag: format!("{tag}[peer={}]", peer.tag),
                forced_peer: Some(index),
                forwarder: !peer.allowed_ips_set,
            });
        }
    } else {
        for index in 1..peers.len() {
            peer_stack[index] = Some(specs.len());
            specs.push(StackSpec {
                tag: format!("{tag}[peer={}]", options.peers[index].tag),
                forced_peer: Some(index),
                forwarder: true,
            });
        }
        if !peers.is_empty() {
            peer_stack[0] = Some(0);
        }
    }
    let stack_count = specs.len();
    let (merged_out_tx, packet_out_rx) = mpsc::channel::<(usize, Vec<u8>)>(1024);
    let mut handles: Vec<Arc<StackHandle>> = Vec::with_capacity(stack_count);
    let mut inner_txs: Vec<mpsc::Sender<Vec<u8>>> = Vec::with_capacity(stack_count);
    for (stack_index, spec) in specs.iter().enumerate() {
        let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let merged = merged_out_tx.clone();
        runtime::spawn_scoped(async move {
            while let Some(packet) = packet_out_rx.recv().await {
                if merged.send((stack_index, packet)).await.is_err() {
                    break;
                }
            }
        });
        let forwarder = spec.forwarder.then(|| Forwarder {
            engine: engine.clone(),
            // Unsolicited inbound flows route with the
            // endpoint tag as inbound (official
            // peerHandler JudgeFlow).
            inbound: tag.clone(),
            udp_timeout,
            udp_nat_max: options.udp_nat_max,
            udp_mapping: nat_behavior(&options.udp_mapping),
            udp_filtering: nat_behavior(&options.udp_filtering),
            user_lookup: None,
            dst_rewrite: None,
            reply_source: None,
        });
        let (handle, inner_tx) = start_stack(
            spec.tag.clone(),
            prefixes.clone(),
            mtu,
            udp_timeout,
            forwarder,
            packet_out_tx,
            StackOptions {
                tcp_congestion_control: options.tcp_congestion_control.clone(),
                udp_mapping: options.udp_mapping.clone(),
                udp_filtering: options.udp_filtering.clone(),
                // WireGuard runs its own controller (above).
                on_demand: false,
                // Only the primary stack bridges a system
                // interface (peer stacks are userspace,
                // System=false).
                system: (stack_index == 0 && options.system).then(|| {
                    crate::system_device::SystemDeviceOptions::resolve(&options.name, options.gso)
                }),
            },
        )?;
        handles.push(handle);
        inner_txs.push(inner_tx);
    }
    drop(merged_out_tx);
    // Peer -> primary inbound stack for decapsulated
    // packets, and stack -> forced peer for encapsulation.
    // Explicit mode: allowed peers land on the primary
    // stack, tag-only peers on their own; allowed+tag
    // peers split by source range in run_dec_job.
    let stack_for_peer: Vec<usize> = (0..peers.len())
        .map(|index| {
            if explicit && options.peers[index].allowed_ips_set {
                0
            } else {
                peer_stack[index].unwrap_or(0)
            }
        })
        .collect();
    let forced_peer: Vec<Option<usize>> = specs.iter().map(|spec| spec.forced_peer).collect();
    let handle = handles[0].clone();
    // Peer-selection views for tagged peers; the view
    // dials that peer's own stack, so a derived reference
    // selects exactly that peer (any destination).
    let mut peer_views = std::collections::HashMap::new();
    for (index, peer) in options.peers.iter().enumerate() {
        if peer.tag.is_empty() {
            continue;
        }
        let Some(stack) = peer_stack[index] else {
            continue;
        };
        peer_views.insert(
            peer.tag.clone(),
            Arc::new(WgEndpoint {
                network: network.clone(),
                tag: format!("{tag}[peer={}]", peer.tag),
                handle: handles[stack].clone(),
                addresses: addresses.clone(),
                allowed_ips: vec![(0, 0, false), (0, 0, true)],
                on_demand: on_demand.clone(),
                peer_views: std::collections::HashMap::new(),
            }),
        );
    }
    // gotatun transport loop on a dedicated thread with a
    // `workers`-thread runtime (wireguard-go encryption /
    // decryption / handshake worker pools).
    let on_demand_transport = on_demand.clone();
    let transport_engine = engine.clone();
    let transport_log_tag = common::instance_log_tag("endpoint", "wireguard", &tag);
    let scope = engine.engine_scope().or_else(runtime::current_engine_scope);
    std::thread::spawn(move || {
        let worker_seq = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name_fn(move || {
                let n = worker_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                format!("sb-wg{n}")
            })
            .enable_all()
            .build()
            .expect("wireguard runtime");
        runtime.block_on(runtime::with_engine_scope_opt(
            scope,
            Box::pin(run_transport(
                transport_engine,
                transport_log_tag,
                peers,
                rate_limiter,
                socket,
                binding,
                mtu,
                workers,
                cmd_rx,
                packet_out_rx,
                inner_txs,
                stack_for_peer,
                peer_stack,
                forced_peer,
                suspended,
                on_demand_transport,
            )),
        ));
    });
    Ok(Arc::new(WgEndpoint {
        network,
        tag,
        handle,
        addresses,
        allowed_ips,
        on_demand,
        peer_views,
    }))
}

/// Upper bound for `workers` (resource bound; upstream
/// spawns 3 goroutines per worker with no cap).
const MAX_WORKERS: usize = 256;
/// Per-shard job queue capacity; queue-full packets drop.
const WORKER_QUEUE: usize = 256;

/// wireguard-go `device.NewDevice` workers semantics:
/// 0 = GOMAXPROCS (here available parallelism), N = N
/// encryption + N decryption workers. Negative panics
/// upstream (WaitGroup.Add); here it is an explicit error.
fn resolve_workers(workers: i64) -> Result<usize, CoreError> {
    match workers {
        0 => Ok(std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(MAX_WORKERS)),
        1.. => Ok((workers as usize).min(MAX_WORKERS)),
        _ => Err(msg("workers must not be negative")),
    }
}

/// Snapshot of a peer's send path, taken under the peer
/// lock so datagram sends run outside it (parallel sends
/// from encryption/decryption workers).
struct SendTarget {
    reserved: [u8; 3],
    endpoint: Option<SocketAddr>,
    detour_conn: Option<Arc<PacketConn>>,
    endpoint_addr: Option<UdpAddr>,
}

impl Peer {
    fn send_target(&self) -> SendTarget {
        SendTarget {
            reserved: self.reserved,
            endpoint: self.endpoint,
            detour_conn: self.detour_conn.clone(),
            endpoint_addr: self.endpoint_addr.clone(),
        }
    }

    /// Roaming: the last authenticated source wins
    /// (wireguard-go); detour peers keep their configured path.
    fn roam(&mut self, src: Option<SocketAddr>) {
        if let Some(src) = src {
            if self.detour_conn.is_none() {
                self.endpoint = Some(src);
            }
        }
    }
}

/// (inner packets, outer sends with destination override,
/// handled) from one decapsulation.
/// (inner packets with source IP, outer sends, handled).
type DecapOutcome = (
    Vec<(IpAddr, Vec<u8>)>,
    Vec<(Vec<u8>, Option<SocketAddr>)>,
    bool,
);

enum EncJob {
    Packet { peer: usize, packet: Vec<u8> },
    Timer { peer: usize },
}

enum DecJob {
    Datagram {
        candidates: Vec<usize>,
        src: Option<SocketAddr>,
        data: Vec<u8>,
    },
    UpdateEndpoint {
        peer: usize,
        endpoint: SocketAddr,
    },
}

/// Shared transport state. Peers sit behind per-peer locks:
/// gotatun `Tunn` is `&mut`, so one peer's crypto
/// serializes (as in gotatun's own device layer), while
/// different peers — and socket/stack IO around the crypto —
/// run in parallel across the worker pools.
struct Shared {
    engine: Arc<dyn DialContext>,
    log_tag: String,
    peers: Vec<Arc<Mutex<Peer>>>,
    /// Immutable allowed_ips per peer for cryptokey routing
    /// in the dispatch loop (no lock needed).
    peer_allowed: Vec<Vec<(u128, u32, bool)>>,
    /// Decapsulated packets route to the stack owning the
    /// peer; allowed+tag peers split by source range
    /// (in-range -> primary `stack_for_peer`, out-of-range
    /// -> outbound-only `peer_stack`).
    stack_for_peer: Vec<usize>,
    peer_stack: Vec<Option<usize>>,
    /// Outbound flow -> originating stack (mixed-mode
    /// reply dispatch), bounded and expiring.
    flows: Mutex<std::collections::HashMap<FlowKey, (usize, std::time::Instant)>>,
    rate_limiter: Arc<RateLimiter>,
    socket: Option<Arc<DeviceSocket>>,
    paused: std::sync::atomic::AtomicBool,
    mtu: usize,
}

impl Shared {
    fn register_flow(&self, stack: usize, packet: &[u8]) {
        let Some(key) = flow_key(packet) else {
            return;
        };
        let mut flows = self.flows.lock().unwrap();
        if flows.len() >= 8192 {
            let cutoff = std::time::Instant::now() - Duration::from_secs(300);
            flows.retain(|_, (_, seen)| *seen > cutoff);
            if flows.len() >= 8192 {
                return;
            }
        }
        flows.insert(key, (stack, std::time::Instant::now()));
    }

    fn flow_stack(&self, packet: &[u8]) -> Option<usize> {
        let (proto, src, sport, dst, dport) = flow_key(packet)?;
        let reverse = (proto, dst, dport, src, sport);
        let mut flows = self.flows.lock().unwrap();
        let (stack, seen) = flows.get(&reverse).copied()?;
        if seen.elapsed() > Duration::from_secs(300) {
            flows.remove(&reverse);
            return None;
        }
        flows.insert(reverse, (stack, std::time::Instant::now()));
        Some(stack)
    }

    fn peer_for(&self, dst: IpAddr) -> Option<usize> {
        let mut best: Option<(u32, usize)> = None;
        for (index, allowed) in self.peer_allowed.iter().enumerate() {
            for prefix in allowed {
                if prefix_match(prefix, dst) && best.is_none_or(|(bits, _)| prefix.1 >= bits) {
                    best = Some((prefix.1, index));
                }
            }
        }
        best.map(|(_, index)| index)
    }

    fn mtu_u16(&self) -> u16 {
        u16::try_from(self.mtu).unwrap_or(u16::MAX)
    }

    /// Send one outer datagram; `dst_override` addresses a
    /// source that is not (yet) the peer endpoint (cookie
    /// replies).
    async fn send_with_target(
        &self,
        target: &SendTarget,
        mut data: Vec<u8>,
        dst_override: Option<SocketAddr>,
    ) {
        if self.paused.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        // client_bind.go: reserved bytes patched at the bind layer.
        if target.reserved != [0; 3] && data.len() > 3 {
            data[1..4].copy_from_slice(&target.reserved);
        }
        if let Some(conn) = &target.detour_conn {
            if let Some(addr) = &target.endpoint_addr {
                let _ = conn.send_to(&data, addr).await;
            }
        } else if let (Some(socket), Some(endpoint)) =
            (&self.socket, dst_override.or(target.endpoint))
        {
            socket.send_to(&data, endpoint).await;
        }
    }

    async fn send_datagram(
        &self,
        peer_index: usize,
        data: Vec<u8>,
        dst_override: Option<SocketAddr>,
    ) {
        let target = self.peers[peer_index].lock().unwrap().send_target();
        self.send_with_target(&target, data, dst_override).await;
    }

    /// Encapsulate one inner packet under the peer lock;
    /// returns outer datagrams to send (handshake initiation
    /// or data; empty while a handshake is in flight and the
    /// packet queued inside gotatun).
    fn encapsulate_sync(&self, peer_index: usize, packet: &[u8]) -> Vec<Vec<u8>> {
        let mtu = self.mtu_u16();
        let mut peer = self.peers[peer_index].lock().unwrap();
        match peer
            .tunn
            .handle_outgoing_packet(Packet::from_bytes(BytesMut::from(packet)), || mtu)
        {
            Some(kind) => vec![wg_bytes(kind)],
            None => Vec::new(),
        }
    }

    fn drain_queued_sync(peer: &mut Peer, mtu: u16) -> Vec<Vec<u8>> {
        peer.tunn.get_queued_packets(|| mtu).map(wg_bytes).collect()
    }

    /// Decapsulate one outer datagram under the peer lock.
    /// Returns (inner packets, outer sends with optional
    /// destination override, handled): `handled` false lets
    /// the caller try the next candidate peer. Sends are
    /// executed by the caller outside the lock, in order
    /// (handshake response before queued data).
    fn decapsulate_sync(
        &self,
        peer_index: usize,
        src: Option<SocketAddr>,
        mut data: Vec<u8>,
    ) -> DecapOutcome {
        let mtu = self.mtu_u16();
        let mut peer = self.peers[peer_index].lock().unwrap();
        if peer.reserved != [0; 3] && data.len() > 3 {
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
            .or(peer.endpoint)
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
                return (Vec::new(), vec![(wg_bytes(cookie_reply), src)], true);
            }
            Err(TunnResult::Err(e)) => {
                self.engine
                    .log_tagged_lazy(common::LogLevel::Debug, &self.log_tag, &|| {
                        format!("wireguard verify error from {src:?}: {e:?}")
                    });
                return (Vec::new(), Vec::new(), false);
            }
            Err(_) => return (Vec::new(), Vec::new(), false),
        };
        // Step 2: dispatch by packet type.
        match peer.tunn.handle_incoming_packet(kind) {
            TunnResult::WriteToNetwork(out) => {
                let out = wg_bytes(out);
                if std::env::var_os("SINGBOX_WG_DEBUG").is_some() {
                    self.engine
                        .log_tagged_lazy(common::LogLevel::Debug, &self.log_tag, &|| {
                            format!("wg write-to-network {} bytes", out.len())
                        });
                }
                peer.roam(src);
                // Step 3: a session may now exist; flush the queue.
                let mut sends = vec![(out, None)];
                sends.extend(
                    Self::drain_queued_sync(&mut peer, mtu)
                        .into_iter()
                        .map(|data| (data, None)),
                );
                (Vec::new(), sends, true)
            }
            TunnResult::WriteToTunnel(packet) => {
                if packet.as_ref().is_empty() {
                    // Authenticated keepalive: roam, nothing inner.
                    peer.roam(src);
                    return (Vec::new(), Vec::new(), true);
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
                        self.engine.log_tagged_lazy(
                            common::LogLevel::Debug,
                            &self.log_tag,
                            &|| format!("wg dropping invalid inner packet from {src:?}"),
                        );
                    }
                    return (Vec::new(), Vec::new(), true);
                };
                if std::env::var_os("SINGBOX_WG_DEBUG").is_some() {
                    self.engine
                        .log_tagged_lazy(common::LogLevel::Debug, &self.log_tag, &|| {
                            format!("wg inner {} bytes from {src_ip}", inner.len())
                        });
                }
                if !peer.accept_any_source
                    && !peer.allowed_ips.iter().any(|p| prefix_match(p, src_ip))
                {
                    return (Vec::new(), Vec::new(), true);
                }
                peer.roam(src);
                // Receiving data can promote a rekeyed session to
                // current; flush anything queued meanwhile.
                let sends = Self::drain_queued_sync(&mut peer, mtu)
                    .into_iter()
                    .map(|data| (data, None))
                    .collect();
                (vec![(src_ip, inner)], sends, true)
            }
            // Cookie reply consumed; no endpoint change.
            TunnResult::Done => (Vec::new(), Vec::new(), true),
            TunnResult::Err(e) => {
                self.engine
                    .log_tagged_lazy(common::LogLevel::Debug, &self.log_tag, &|| {
                        format!("wireguard decapsulate error from {src:?}: {e:?}")
                    });
                (Vec::new(), Vec::new(), false)
            }
        }
    }

    async fn run_enc_job(&self, job: EncJob, suspended: &std::sync::atomic::AtomicBool) {
        // Suspended (device Down): queued inner packets and
        // timer work drop until a lease/packet wake resumes.
        if suspended.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        match job {
            EncJob::Packet { peer, packet } => {
                for data in self.encapsulate_sync(peer, &packet) {
                    self.send_datagram(peer, data, None).await;
                }
            }
            EncJob::Timer { peer } => {
                // gotatun timers: handshake retransmit,
                // keepalive, rekey (wireguard-go device timers).
                let out = {
                    let mut peer_state = self.peers[peer].lock().unwrap();
                    match peer_state.tunn.update_timers() {
                        Ok(Some(kind)) => Some(wg_bytes(kind)),
                        _ => None,
                    }
                };
                if let Some(data) = out {
                    self.send_datagram(peer, data, None).await;
                }
            }
        }
    }

    /// Returns false when the inner stack is gone (transport
    /// should stop).
    async fn run_dec_job(&self, job: DecJob, inner_txs: &[mpsc::Sender<Vec<u8>>]) -> bool {
        match job {
            DecJob::UpdateEndpoint { peer, endpoint } => {
                if let Some(peer) = self.peers.get(peer) {
                    peer.lock().unwrap().endpoint = Some(endpoint);
                }
                true
            }
            DecJob::Datagram {
                candidates,
                src,
                data,
            } => {
                for index in candidates {
                    let (inner, sends, handled) = self.decapsulate_sync(index, src, data.clone());
                    // Snapshot after any roam so handshake
                    // responses and queued data go to the
                    // authenticated source.
                    let target = self.peers[index].lock().unwrap().send_target();
                    for (data, dst_override) in sends {
                        self.send_with_target(&target, data, dst_override).await;
                    }
                    for (src_ip, packet) in inner {
                        // Allowed+tag peer: in-range sources
                        // belong to the primary table,
                        // out-of-range only as replies on
                        // the outbound-only peer stack.
                        let allowed = self.peer_allowed.get(index);
                        let has_allowed = allowed.is_some_and(|a| !a.is_empty());
                        let in_range = allowed
                            .is_some_and(|allowed| allowed.iter().any(|p| prefix_match(p, src_ip)));
                        let stack = match self.flow_stack(&packet) {
                            // Reply to a flow this endpoint
                            // sent: back to its stack.
                            Some(stack) => stack,
                            // Unsolicited in-range: primary
                            // table (system delivery).
                            None if in_range => {
                                self.stack_for_peer.get(index).copied().unwrap_or(0)
                            }
                            // Unsolicited out-of-range from
                            // an allowed+tag peer: dropped
                            // (outbound-only peer stack).
                            None if has_allowed
                                && self.peer_stack.get(index).copied().flatten().is_some() =>
                            {
                                continue;
                            }
                            None => self.stack_for_peer.get(index).copied().unwrap_or(0),
                        };
                        if inner_txs[stack].send(packet).await.is_err() {
                            return false;
                        }
                    }
                    if handled {
                        break;
                    }
                }
                true
            }
        }
    }
}

/// Spawn the encryption/decryption worker pools: `workers`
/// shards each (wireguard-go RoutineEncryption /
/// RoutineDecryption), peers pinned by index so per-peer
/// order is FIFO while peers run in parallel.
fn spawn_workers(
    shared: &Arc<Shared>,
    workers: usize,
    inner_txs: Vec<mpsc::Sender<Vec<u8>>>,
    suspended: Arc<std::sync::atomic::AtomicBool>,
    dead: Arc<std::sync::atomic::AtomicBool>,
) -> (Vec<mpsc::Sender<EncJob>>, Vec<mpsc::Sender<DecJob>>) {
    let mut enc_txs = Vec::with_capacity(workers);
    let mut dec_txs = Vec::with_capacity(workers);
    for _ in 0..workers {
        let (enc_tx, mut enc_rx) = mpsc::channel::<EncJob>(WORKER_QUEUE);
        enc_txs.push(enc_tx);
        let enc_shared = shared.clone();
        let suspended = suspended.clone();
        runtime::spawn_scoped(async move {
            while let Some(job) = enc_rx.recv().await {
                enc_shared.run_enc_job(job, &suspended).await;
            }
        });
        let (dec_tx, mut dec_rx) = mpsc::channel::<DecJob>(WORKER_QUEUE);
        dec_txs.push(dec_tx);
        let dec_shared = shared.clone();
        let inner_txs = inner_txs.clone();
        let dead = dead.clone();
        runtime::spawn_scoped(async move {
            while let Some(job) = dec_rx.recv().await {
                if !dec_shared.run_dec_job(job, &inner_txs).await {
                    dead.store(true, std::sync::atomic::Ordering::SeqCst);
                    return;
                }
            }
        });
    }
    (enc_txs, dec_txs)
}

/// gotatun transport loop: dispatch inner packets to the
/// encryption workers, outer datagrams to the decryption
/// workers, drive peer timers through the encryption pool.
#[allow(clippy::too_many_arguments)]
async fn run_transport(
    engine: Arc<dyn DialContext>,
    log_tag: String,
    peers: Vec<Peer>,
    rate_limiter: Arc<RateLimiter>,
    socket: Option<Arc<DeviceSocket>>,
    mut binding: TransportBinding,
    mtu: usize,
    workers: usize,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    mut packet_out_rx: mpsc::Receiver<(usize, Vec<u8>)>,
    inner_txs: Vec<mpsc::Sender<Vec<u8>>>,
    stack_for_peer: Vec<usize>,
    peer_stack: Vec<Option<usize>>,
    forced_peer: Vec<Option<usize>>,
    suspended: Arc<std::sync::atomic::AtomicBool>,
    on_demand: Arc<OnDemandController>,
) {
    let is_suspended = || suspended.load(std::sync::atomic::Ordering::SeqCst);
    let peer_allowed = peers.iter().map(|peer| peer.allowed_ips.clone()).collect();
    let shared = Arc::new(Shared {
        engine,
        log_tag,
        peers: peers
            .into_iter()
            .map(|peer| Arc::new(Mutex::new(peer)))
            .collect(),
        peer_allowed,
        stack_for_peer,
        peer_stack,
        flows: Mutex::new(std::collections::HashMap::new()),
        rate_limiter,
        socket: socket.clone(),
        paused: Default::default(),
        mtu,
    });
    let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (enc_txs, dec_txs) =
        spawn_workers(&shared, workers, inner_txs, suspended.clone(), dead.clone());
    let shard = |peer: usize| peer % workers;
    let mut recv_buf = vec![0u8; 65536];
    let mut timer = tokio::time::interval(Duration::from_millis(200));
    let mut retry = None;
    let mut wake = binding.changes.clone();
    loop {
        if dead.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        tokio::select! {
            changed=wake.changed()=>{
                if changed.is_err(){break;}
                let paused=*wake.borrow_and_update();
                shared.paused.store(paused,std::sync::atomic::Ordering::Release);
                retry=(!paused).then(tokio::time::Instant::now);
            }
            _=async {if let Some(at)=retry{tokio::time::sleep_until(at).await}else{std::future::pending().await}}, if !is_suspended()=>{
                retry=None;
                binding.changes.borrow_and_update();
                if *binding.changes.borrow() {continue;}
                // A new publication cancels a slow detour rebuild. Keep
                // transport work bounded even if a detour never answers.
                let result=tokio::select!{
                    biased;
                    changed=wake.changed()=>{
                        if changed.is_err(){break;}
                        wake.mark_changed();
                        continue;
                    }
                    result=tokio::time::timeout(Duration::from_secs(5),binding.rebind(&shared))=>result,
                };
                if !matches!(result,Ok(Ok(()))){
                    shared.engine.log_tagged_lazy(common::LogLevel::Warn,&shared.log_tag,&||format!("wireguard rebind failed: {result:?}"));
                    retry=Some(tokio::time::Instant::now()+Duration::from_secs(1));
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {break};
                match cmd {
                    Cmd::UpdatePeerEndpoint { peer, endpoint } => {
                        // Through the peer's decryption shard
                        // so it orders against decapsulations
                        // (roaming) for that peer.
                        let _ = dec_txs[shard(peer)].try_send(DecJob::UpdateEndpoint {
                            peer,
                            endpoint,
                        });
                    }
                    Cmd::Datagram { generation,peer, src, data } => {
                        if generation!=binding.generation || *wake.borrow() {continue;}
                        // Inbound packet wakes a suspended device
                        // (WakeForPacket) and arms the grace window.
                        on_demand.touch_packet(is_suspended());
                        let _ = dec_txs[shard(peer)].try_send(DecJob::Datagram {
                            candidates: vec![peer],
                            src,
                            data,
                        });
                    }
                }
            }
            packet = packet_out_rx.recv() => {
                let Some((stack, packet)) = packet else { break };
                // Suspended (device Down): inner packets drop
                // until a lease/packet wake resumes.
                if *wake.borrow() || is_suspended() || packet.len() > mtu {
                    continue;
                }
                // Peer stacks force their peer; the primary
                // stack uses cryptokey routing by allowed_ips
                // longest prefix (explicit mode; otherwise
                // the first peer's default route matches).
                // No peer = dropped, as in wireguard-go
                // routing.
                shared.register_flow(stack, &packet);
                let Some(peer) = forced_peer
                    .get(stack)
                    .copied()
                    .flatten()
                    .or_else(|| dst_address(&packet).and_then(|dst| shared.peer_for(dst)))
                else {
                    continue;
                };
                // Queue-full drops (TCP retransmits) rather
                // than stalling the dispatch loop.
                let _ = enc_txs[shard(peer)].try_send(EncJob::Packet { peer, packet });
            }
            recv = async {
                match &socket {
                    Some(socket) => socket.recv_from(&mut recv_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if *wake.borrow(){continue;}
                if let Ok((n, src)) = recv {
                    on_demand.touch_packet(is_suspended());
                    if std::env::var_os("SINGBOX_WG_DEBUG").is_some() {
                        shared.engine.log_tagged_lazy(common::LogLevel::Debug, &shared.log_tag, &|| format!("wg recv {n} bytes type={} from {src}", recv_buf.first().copied().unwrap_or(0)));
                    }
                    let data = recv_buf[..n].to_vec();
                    // Demux: configured/roamed endpoint match first;
                    // unknown sources try inbound-only peers, then
                    // every peer (handshake identifies the static
                    // key; failures are dropped by gotatun).
                    let endpoints: Vec<Option<SocketAddr>> = shared
                        .peers
                        .iter()
                        .map(|peer| peer.lock().unwrap().endpoint)
                        .collect();
                    let mut candidates: Vec<usize> = endpoints
                        .iter()
                        .enumerate()
                        .filter(|(_, endpoint)| **endpoint == Some(src))
                        .map(|(i, _)| i)
                        .collect();
                    if candidates.is_empty() {
                        candidates = endpoints
                            .iter()
                            .enumerate()
                            .filter(|(_, endpoint)| endpoint.is_none())
                            .map(|(i, _)| i)
                            .collect();
                    }
                    if candidates.is_empty() {
                        candidates = (0..shared.peers.len()).collect();
                    }
                    if let Some(first) = candidates.first() {
                        let _ = dec_txs[shard(*first)].try_send(DecJob::Datagram {
                            candidates,
                            src: Some(src),
                            data,
                        });
                    }
                }
            }
            _ = timer.tick() => {
                if *wake.borrow() || is_suspended() {
                    continue;
                }
                for peer in 0..shared.peers.len() {
                    let _ = enc_txs[shard(peer)].try_send(EncJob::Timer { peer });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workers_resolution_matches_wireguard_go() {
        // 0 = GOMAXPROCS analog (available parallelism, >= 1).
        let default = resolve_workers(0).unwrap();
        assert!((1..=MAX_WORKERS).contains(&default));
        assert_eq!(resolve_workers(1).unwrap(), 1);
        assert_eq!(resolve_workers(4).unwrap(), 4);
        // Resource bound cap.
        assert_eq!(resolve_workers(100_000).unwrap(), MAX_WORKERS);
        // Negative: explicit error, not upstream's panic.
        assert!(resolve_workers(-1).is_err());
    }

    #[tokio::test]
    async fn batch109_wireguard_udp_rebind_bidirectional() {
        for fixed in [false, true] {
            let addr = if fixed {
                std::net::UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
            } else {
                "127.0.0.1:0".parse().unwrap()
            };
            let device = DeviceSocket::open(addr).await.unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local = || async {
                device
                    .live
                    .read()
                    .await
                    .as_ref()
                    .unwrap()
                    .local_addr()
                    .unwrap()
            };
            let old = local().await;
            device.rebind().await.unwrap();
            let new = local().await;
            eprintln!("wg UDP fixed={fixed} old={old} new={new}");
            assert_eq!(old == new, fixed);
            if !fixed {
                let _released = UdpSocket::bind(old).await.unwrap();
            }
            let dst = peer.local_addr().unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut buf = [0; 32];
                device.send_to(b"sent", dst).await;
                assert_eq!(peer.recv_from(&mut buf).await.unwrap(), (4, new));
                assert_eq!(&buf[..4], b"sent");
                peer.send_to(b"received", new).await.unwrap();
                assert_eq!(device.recv_from(&mut buf).await.unwrap(), (8, dst));
                assert_eq!(&buf[..8], b"received");
            })
            .await
            .unwrap();
        }
    }

    struct NullContext;
    impl DialContext for NullContext {
        fn resolve_domain<'a>(
            &'a self,
            _host: &'a str,
            _server: Option<&'a str>,
            _strategy: Option<&'a str>,
            _inbound: &'a str,
            _tcp: bool,
        ) -> adapter::BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn dial<'a>(
            &'a self,
            _target: &'a common::Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            Box::pin(async { Err(msg("null context")) })
        }
        fn route(&self, _target: &common::Target) -> Result<adapter::RouteDecision, CoreError> {
            Err(msg("null context"))
        }
        fn resolve_group_network(
            &self,
            _tag: &str,
            _depth: usize,
            _network: &str,
        ) -> Result<String, CoreError> {
            Err(msg("null context"))
        }
        fn listen_packet_leaf<'a>(
            &'a self,
            _tag: &'a str,
            _dst: &'a UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
            Box::pin(async { Err(msg("null context")) })
        }
        fn udp_forward<'a>(
            &'a self,
            _inbound: &'a str,
            _src: (IpAddr, u16),
            _dst: &'a UdpAddr,
            _payload: &'a [u8],
            _timeout: Duration,
            _mapping: adapter::NatBehavior,
            _filtering: adapter::NatBehavior,
            _nat_max: u32,
            _reply: adapter::ReplySink,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("null context")) })
        }
        fn dns_exchange_raw<'a>(
            &'a self,
            _query: &'a [u8],
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async { Err(msg("null context")) })
        }
        fn handle_hijack_dns<'a>(
            &'a self,
            _stream: BoxStream,
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("null context")) })
        }
    }

    fn inner_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0,
            0,
            64,
            17,
            0,
            0,
        ];
        packet.extend_from_slice(&src);
        packet.extend_from_slice(&dst);
        packet.extend_from_slice(payload);
        packet
    }

    fn make_peer(
        own_private: [u8; 32],
        peer_public: [u8; 32],
        allowed: &str,
        endpoint: Option<SocketAddr>,
        index_table: IndexTable,
        rate_limiter: Arc<RateLimiter>,
    ) -> Peer {
        Peer {
            tunn: Tunn::new(
                StaticSecret::from(own_private),
                PublicKey::from(peer_public),
                None,
                None,
                index_table,
                rate_limiter,
            ),
            allowed_ips: common::parse_cidr(allowed).into_iter().collect(),
            accept_any_source: false,
            reserved: [0; 3],
            endpoint,
            detour_conn: None,
            endpoint_addr: None,
        }
    }

    fn public_of(private: [u8; 32]) -> [u8; 32] {
        *PublicKey::from(&StaticSecret::from(private)).as_bytes()
    }

    /// In-memory outer transport for the workers test: the
    /// detour packet-conn path captures datagrams into a
    /// channel (real UDP loopback is EPERM in some sandboxes).
    struct CaptureConn {
        tx: mpsc::Sender<Vec<u8>>,
    }
    impl adapter::PacketConnection for CaptureConn {
        fn send_to<'a>(
            &'a self,
            payload: &'a [u8],
            _dst: &'a UdpAddr,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            let tx = self.tx.clone();
            let payload = payload.to_vec();
            Box::pin(async move { tx.send(payload).await.map_err(|_| msg("capture closed")) })
        }
        fn recv_from<'a>(
            &'a self,
        ) -> adapter::BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
            Box::pin(async { Err(msg("capture is send-only")) })
        }
    }

    fn capture_conn(tx: mpsc::Sender<Vec<u8>>) -> Arc<PacketConn> {
        let conn: PacketConn = Arc::new(CaptureConn { tx });
        Arc::new(conn)
    }

    /// Two peers on two encryption shards encrypt
    /// concurrently; every packet arrives, per-peer order
    /// preserved, and the receiving side decapsulates all of
    /// them through its decryption workers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn workers_encrypt_decrypt_two_peers_concurrently() {
        // Side A (client, 2 peers) <-> side B (server, 2 peer
        // slots for one identity, demux by session index),
        // outer datagrams carried by in-memory capture conns.
        let a_addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let b_addr: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let (a_inbox_tx, mut a_inbox_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (b_inbox_tx, mut b_inbox_rx) = mpsc::channel::<Vec<u8>>(1024);
        let a_priv = [11u8; 32];
        let b_priv = [22u8; 32];

        let a_index = IndexTable::from_os_rng();
        let a_rate = Arc::new(RateLimiter::new(
            &PublicKey::from(&StaticSecret::from(a_priv)),
            HANDSHAKE_RATE_LIMIT,
        ));
        let mut a_peers = vec![
            make_peer(
                a_priv,
                public_of(b_priv),
                "10.0.1.0/24",
                Some(b_addr),
                a_index.clone(),
                a_rate.clone(),
            ),
            make_peer(
                a_priv,
                public_of(b_priv),
                "10.0.2.0/24",
                Some(b_addr),
                a_index,
                a_rate.clone(),
            ),
        ];
        for peer in &mut a_peers {
            peer.detour_conn = Some(capture_conn(b_inbox_tx.clone()));
            peer.endpoint_addr = Some(UdpAddr::new("127.0.0.1", 40002));
        }
        let a_shared = Arc::new(Shared {
            engine: Arc::new(NullContext),
            log_tag: "test".into(),
            peer_allowed: a_peers.iter().map(|p| p.allowed_ips.clone()).collect(),
            stack_for_peer: vec![0, 0],
            peer_stack: vec![None, None],
            flows: Mutex::new(std::collections::HashMap::new()),
            peers: a_peers
                .into_iter()
                .map(|p| Arc::new(Mutex::new(p)))
                .collect(),
            rate_limiter: a_rate,
            socket: None,
            paused: Default::default(),
            mtu: 1408,
        });

        let b_index = IndexTable::from_os_rng();
        let b_rate = Arc::new(RateLimiter::new(
            &PublicKey::from(&StaticSecret::from(b_priv)),
            HANDSHAKE_RATE_LIMIT,
        ));
        // One device identity on B, two peer slots for A
        // (demux by session receiver index), mirroring a
        // multi-peer endpoint.
        let mut b_peers = vec![
            make_peer(
                b_priv,
                public_of(a_priv),
                "10.0.0.0/24",
                None,
                b_index.clone(),
                b_rate.clone(),
            ),
            make_peer(
                b_priv,
                public_of(a_priv),
                "10.0.0.0/24",
                None,
                b_index,
                b_rate.clone(),
            ),
        ];
        for peer in &mut b_peers {
            peer.detour_conn = Some(capture_conn(a_inbox_tx.clone()));
            peer.endpoint_addr = Some(UdpAddr::new("127.0.0.1", 40001));
        }
        let b_shared = Arc::new(Shared {
            engine: Arc::new(NullContext),
            log_tag: "test".into(),
            peer_allowed: b_peers.iter().map(|p| p.allowed_ips.clone()).collect(),
            stack_for_peer: vec![0, 0],
            peer_stack: vec![None, None],
            flows: Mutex::new(std::collections::HashMap::new()),
            peers: b_peers
                .into_iter()
                .map(|p| Arc::new(Mutex::new(p)))
                .collect(),
            rate_limiter: b_rate,
            socket: None,
            paused: Default::default(),
            mtu: 1408,
        });

        // Handshake both peers through the sync paths over
        // real sockets: A initiates (packet queued inside
        // gotatun), B responds, A completes and flushes.
        for peer in 0..2 {
            let dst = if peer == 0 {
                [10, 0, 1, 1]
            } else {
                [10, 0, 2, 1]
            };
            let init_sends =
                a_shared.encapsulate_sync(peer, &inner_packet([10, 0, 0, 2], dst, b"hi"));
            assert!(
                !init_sends.is_empty(),
                "encapsulate returned no handshake init for peer {peer}"
            );
            for data in init_sends {
                a_shared.send_datagram(peer, data, None).await;
            }
            let data = tokio::time::timeout(Duration::from_secs(10), b_inbox_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("handshake init timeout peer {peer}"))
                .unwrap();
            let (inner, sends, handled) = b_shared.decapsulate_sync(peer, Some(a_addr), data);
            assert!(handled, "handshake init peer {peer} not handled");
            assert!(inner.is_empty());
            let target = b_shared.peers[peer].lock().unwrap().send_target();
            for (data, dst_override) in sends {
                b_shared.send_with_target(&target, data, dst_override).await;
            }
            let data = tokio::time::timeout(Duration::from_secs(10), a_inbox_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("handshake resp timeout peer {peer}"))
                .unwrap();
            let (_inner, sends, handled) = a_shared.decapsulate_sync(peer, Some(b_addr), data);
            assert!(handled, "handshake resp peer {peer} not handled");
            let target = a_shared.peers[peer].lock().unwrap().send_target();
            for (data, dst_override) in sends {
                a_shared.send_with_target(&target, data, dst_override).await;
            }
            // The queued "hi" packet arrives at B (a keepalive
            // may precede it).
            let mut queued = false;
            for _ in 0..4 {
                let data = tokio::time::timeout(Duration::from_secs(10), b_inbox_rx.recv())
                    .await
                    .unwrap_or_else(|_| panic!("queued packet timeout peer {peer}"))
                    .unwrap();
                let (inner, _sends, handled) = b_shared.decapsulate_sync(peer, Some(a_addr), data);
                assert!(handled, "queued packet peer {peer} not handled");
                if inner.len() == 1 {
                    queued = true;
                    break;
                }
            }
            assert!(queued, "queued packet peer {peer} never arrived");
        }

        // Concurrent phase: 100 packets per peer through the
        // encryption workers (workers=2, one shard per peer).
        let suspended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (inner_tx, _inner_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (enc_txs, _dec_txs) = spawn_workers(
            &a_shared,
            2,
            vec![inner_tx],
            suspended.clone(),
            dead.clone(),
        );
        const PER_PEER: u32 = 100;
        for seq in 0..PER_PEER {
            for peer in 0..2usize {
                let dst = if peer == 0 {
                    [10, 0, 1, 1]
                } else {
                    [10, 0, 2, 1]
                };
                let mut payload = vec![peer as u8];
                payload.extend_from_slice(&seq.to_be_bytes());
                enc_txs[peer % 2]
                    .send(EncJob::Packet {
                        peer,
                        packet: inner_packet([10, 0, 0, 2], dst, &payload),
                    })
                    .await
                    .unwrap();
            }
        }
        // Receive + decapsulate all; per-peer sequence order
        // must be FIFO (shard pinning), no loss/duplication.
        let mut next_seq = [0u32; 2];
        for _ in 0..PER_PEER * 2 {
            let data = tokio::time::timeout(Duration::from_secs(10), b_inbox_rx.recv())
                .await
                .expect("datagram timeout")
                .unwrap();
            let mut delivered = None;
            for peer in 0..2 {
                let (inner, _sends, handled) =
                    b_shared.decapsulate_sync(peer, Some(a_addr), data.clone());
                if handled && !inner.is_empty() {
                    delivered = Some(inner.into_iter().next().unwrap());
                    break;
                }
            }
            let inner = delivered.expect("datagram not decapsulated by either peer");
            let payload = &inner.1[20..];
            let peer = payload[0] as usize;
            let seq = u32::from_be_bytes(payload[1..5].try_into().unwrap());
            assert_eq!(seq, next_seq[peer], "peer {peer} order/loss");
            next_seq[peer] += 1;
        }
        assert_eq!(next_seq, [PER_PEER, PER_PEER]);
    }
}
