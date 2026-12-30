//! UDP data plane: packet connections, NAT/session table, and the
//! per-protocol UDP wire formats that ride on a datagram transport
//! or a stream.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Routing a packet connection (rule match with network=udp,
//!   reject/hijack-dns actions, outbound ListenPacket, bidirectional
//!   packet copy with an activity timeout): `route/route.go`
//!   `routePacketConnection`, `route/conn.go`
//!   `ConnectionManager.NewPacketConnection`, `route/splice.go`
//!   `packetTimeout` (route-option udp_timeout, else protocol
//!   timeout by sniffed/port protocol), `constant/timeout.go`
//!   (UDPTimeout 5m; PortProtocols/ProtocolTimeouts: dns/ntp/stun
//!   10s, quic/dtls 30s), `common/canceler/packet.go` (timeout
//!   refreshed by read/write activity).
//! - Domain destination unmapping / NAT address rewriting:
//!   sagernet/sing `common/bufio/nat.go` (bidirectional NAT packet
//!   conn: replies from the resolved address are presented as the
//!   original destination). Here the reply source reported by the
//!   packet conn is passed through; direct replies therefore carry
//!   the resolved IP (see deviations).
//! - SOCKS5 UDP: `protocol/socks/inbound.go` +
//!   `protocol/mixed/inbound.go` (udp_timeout default UDPTimeout),
//!   sagernet/sing `protocol/socks/handshake.go` (UDP ASSOCIATE:
//!   listen UDP on the TCP local address, reply bind address, wait
//!   for the first packet under the timeout), `protocol/socks/
//!   packet.go` (RSV/FRAG/ATYP header; FRAG byte is skipped, not
//!   validated, upstream), `protocol/socks/client.go`
//!   (CommandUDPAssociate, unspecified bind address falls back to
//!   the server address).
//! - Shadowsocks UDP: `protocol/shadowsocks/outbound.go`
//!   (ListenPacket dials UDP to the server, method DialPacketConn);
//!   sagernet/sing-shadowsocks `shadowaead/protocol.go`
//!   clientPacketConn (per-packet salt, HKDF-SHA1 "ss-subkey",
//!   zero nonce, socksaddr+payload), `shadowaead_2022/protocol.go`
//!   clientPacketConn + `slidingwindow.go` (session/packet ids,
//!   identity headers, AES block-encrypted header + session-key
//!   AEAD with header[4:16] nonce, chacha20 XChaCha with 24-byte
//!   nonce, timestamp ±30s, replay window, port-53 padding,
//!   server-session rollover rules), `none.go` nonePacketConn
//!   (plain socksaddr+payload).
//! - VLESS UDP: `protocol/vless/outbound.go` (packet_encoding
//!   absent = xudp, "" = plain, "packetaddr"; packetaddr rejects
//!   domain destinations), sagernet/sing-vmess `vless/client.go`
//!   PacketConn (CommandUDP request, u16 length-prefixed packets,
//!   response header read before first packet; WritePacketRequest
//!   writes zero addons even with flow), `xudp.go` (mux frames:
//!   length, status new/keep, option data, network byte, vmess
//!   addrport, u16 data length), `packetaddr/` (magic address
//!   `sp.packet-addr.v2fly.arpa`, per-packet family byte 1/2 +
//!   IP + port prefix, fqdn unsupported).
//! - TUN UDP NAT: sagernet/sing-tun `udp_nat.go` (session key by
//!   mapping mode: endpoint-independent = source only,
//!   address-dependent = + destination address,
//!   address-and-port-dependent = + destination port; filtering
//!   modes gate reply peers; LRU cap udp_nat_max, default 16384, iOS 4096;
//!   session lifetime = udp_timeout refreshed by activity),
//!   `stack.go` StackOptions, `protocol/tun/inbound.go`
//!   (udp_timeout default UDPTimeout).
//! - Hysteria2/TUIC UDP datagrams: see `quic.rs`.
//! - VMess UDP: `protocol/vmess/outbound.go` ListenPacket
//!   (packet_encoding "" = CommandUDP chunk packets bound to the
//!   destination, "packetaddr" = magic destination, "xudp" =
//!   CommandMux XUDP frames); see `vmess.rs`.
//! - Trojan UDP: `protocol/trojan/outbound.go` ListenPacket +
//!   `transport/trojan/protocol.go` ClientPacketConn (CommandUDP
//!   handshake, then per packet socksaddr + u16 length + CRLF +
//!   payload; ReadPacket mirrors it).
//! - AnyTLS UDP: `protocol/anytls/outbound.go` UoT client (sing
//!   `common/uot`: dial magic `sp.v2.udp-over-tcp.arpa`, request
//!   isConnect=false + destination socksaddr, then per packet
//!   AddrParser address (family 0/1/2) + u16 length + payload).
//!
//! Deviations (explicit):
//! - One routed packet connection per NAT session, as upstream:
//!   route rules are evaluated for the first destination of a
//!   session; later destinations in the same session reuse the
//!   outbound (endpoint-independent mapping). This matches the
//!   official packet-connection model, it is not per-packet
//!   routing.
//! - Egress-interface classification (sing-tun classify()):
//!   endpoint-independent sessions are keyed by the egress
//!   interface index whose prefix contains the destination,
//!   and sessions of a vanished interface are closed on the
//!   next forward (common::egress; getifaddrs on Unix, class 0
//!   elsewhere).
//! - Domain unmapping for accepted TUN UDP lives in the flow
//!   dispatcher return path (tun_dispatch.rs); other inbounds
//!   report the actual peer address from the packet conn.
//! - shadowtls is TCP-only upstream and errors as such; ssh is
//!   TCP-only upstream too. TUIC udp_over_stream (UoT) is not
//!   ported and errors. VMess plain UDP is bound to the first
//!   destination (official clientPacketConn ignores per-packet
//!   destination); packets over the 15000 chunk size error.
//! - SS2022 chacha packet nonce is fresh getrandom per packet
//!   (upstream derives it from a blake3 XOF stream; wire format
//!   identical).

use adapter::{NatBehavior, PacketConn, ReplySink};
use common::{CoreError, UdpAddr};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use adapter::{NatBehavior as NatBehaviorAlias, ReplySink as ReplySinkAlias};
pub use common::UdpAddr as UdpAddrAlias;

use tokio::sync::Notify;

// sing-tun/udp_nat.go NewUDPNAT: iOS has a smaller default.
const DEFAULT_NAT_MAX: usize = if cfg!(target_os = "ios") { 4096 } else { 16384 };

/// constant/timeout.go UDPTimeout.
pub const UDP_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// constant/timeout.go PortProtocols + ProtocolTimeouts.
pub fn protocol_timeout(port: u16) -> Option<Duration> {
    match port {
        53 | 123 | 3478 => Some(Duration::from_secs(10)),
        443 => Some(Duration::from_secs(30)),
        _ => None,
    }
}

/// B-T5: constant/timeout.go ProtocolTimeouts keyed by the
/// sniffed protocol (route/splice.go packetTimeout uses
/// metadata.Protocol before the port protocol).
pub fn sniffed_protocol_timeout(protocol: &str) -> Option<Duration> {
    match protocol {
        "dns" | "ntp" | "stun" => Some(Duration::from_secs(10)),
        "quic" | "dtls" => Some(Duration::from_secs(30)),
        _ => None,
    }
}

/// B-T5: effective UDP session timeout. Upstream has two
/// independent layers: the inbound UDP NAT session timeout
/// (inbound udp_timeout, default 5m) and the router packet
/// canceler (route/splice.go packetTimeout: route-action
/// udp_timeout, else sniffed-protocol timeout, else
/// port-protocol timeout). The session dies at whichever
/// fires first, so the route/protocol value is capped by
/// the inbound timeout instead of overriding it.
pub fn packet_timeout(
    route_udp_timeout: Option<Duration>,
    sniffed_protocol: Option<&str>,
    dst_port: u16,
    inbound_timeout: Duration,
) -> Duration {
    let candidate = route_udp_timeout
        .filter(|t| !t.is_zero())
        .or_else(|| sniffed_protocol.and_then(sniffed_protocol_timeout))
        .or_else(|| protocol_timeout(dst_port));
    match candidate {
        Some(timeout) => timeout.min(inbound_timeout),
        None => inbound_timeout,
    }
}

/// Per-session sent-peer tracking cap (filtering state).
/// One session spraying many destinations must not grow
/// this without bound; oldest peers evict first (their
/// replies then fail address-dependent filtering, the
/// bounded tradeoff) and evictions are counted.
pub const SENT_PEERS_MAX: usize = 1024;

#[derive(Default)]
struct SentPeers {
    addrs: HashSet<(String, u16)>,
    addr_order: VecDeque<(String, u16)>,
    ips: HashSet<IpAddr>,
    ip_order: VecDeque<IpAddr>,
    domain: bool,
    evicted: u64,
}

impl SentPeers {
    fn record(&mut self, dst: &UdpAddr) {
        let addr = (dst.host.clone(), dst.port);
        if self.addrs.insert(addr.clone()) {
            self.addr_order.push_back(addr);
            while self.addrs.len() > SENT_PEERS_MAX {
                let Some(oldest) = self.addr_order.pop_front() else {
                    break;
                };
                if self.addrs.remove(&oldest) {
                    self.evicted += 1;
                }
            }
        }
        match dst.ip() {
            Some(ip) => {
                if self.ips.insert(ip) {
                    self.ip_order.push_back(ip);
                    while self.ips.len() > SENT_PEERS_MAX {
                        let Some(oldest) = self.ip_order.pop_front() else {
                            break;
                        };
                        if self.ips.remove(&oldest) {
                            self.evicted += 1;
                        }
                    }
                }
            }
            None => self.domain = true,
        }
    }

    /// sing-tun udp_nat.go allowPeer.
    fn allow(&self, peer: &UdpAddr, filtering: NatBehavior) -> bool {
        match filtering {
            NatBehavior::EndpointIndependent => true,
            NatBehavior::AddressDependent => {
                self.domain || peer.ip().is_some_and(|ip| self.ips.contains(&ip))
            }
            NatBehavior::AddressAndPortDependent => {
                self.domain || self.addrs.contains(&(peer.host.clone(), peer.port))
            }
        }
    }
}

struct UdpSession {
    conn: Arc<PacketConn>,
    last_active: Mutex<Instant>,
    timeout: Duration,
    sent: Mutex<SentPeers>,
    filtering: NatBehavior,
    reply: Mutex<ReplySink>,
    closed: AtomicBool,
    close_notify: Notify,
    /// Ingress payload bytes currently being forwarded for
    /// this session (budget accounting, see UdpSessions).
    inflight_bytes: AtomicUsize,
}

impl UdpSession {
    fn touch(&self) {
        *self.last_active.lock().unwrap() = Instant::now();
    }
    fn expired(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
            || self.last_active.lock().unwrap().elapsed() >= self.timeout
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_notify.notify_waiters();
    }
    /// Wait until closed without missing a close that races
    /// registration: `notify_waiters` stores no permit, so the
    /// waiter is enabled first and the closed flag re-checked
    /// after registration (external review: a missed wakeup
    /// delayed reply-loop exit until the UDP timeout).
    async fn wait_closed(&self) {
        let notified = self.close_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
    }
}

#[derive(PartialEq, Eq, Hash, Clone)]
struct SessionKey {
    inbound: String,
    src: (IpAddr, u16),
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    /// Egress interface class (endpoint-independent mapping
    /// only, sing-tun udp_nat.go sessionKey).
    egress_class: u32,
}

/// Engine UDP session/NAT table. Sessions are routed once (first
/// destination) and expire after an activity timeout, mirroring
/// the official packet-connection + sing-tun UDP NAT model.
/// NAT table eviction counters (external review 39).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpNatStats {
    pub evicted_expired: u64,
    pub evicted_lru: u64,
    pub evicted_per_inbound_quota: u64,
    /// Ingress packets dropped by the byte budget below.
    pub budget_dropped: u64,
    /// Session creations refused at the in-flight dial cap.
    pub dial_dropped: u64,
    /// Sent-peer entries evicted at the per-session cap
    /// (summed over live sessions at snapshot time).
    pub sent_peers_evicted: u64,
}

/// UDP ingress byte budget: payload bytes concurrently
/// being forwarded (session creation + send) are capped
/// per session and globally, so per-packet task spawns at
/// the inbounds cannot pin unbounded payload memory while
/// a dial/send stalls. Excess packets drop (counted),
/// never queue: UDP has no sender backpressure. Values
/// follow the official sing-tun UDP queue sizing
/// (~208KiB per session, 32MiB global); host memory
/// pressure (oom-killer state, when wired) halves both
/// at warning and zeroes them at critical.
pub const UDP_SESSION_INGRESS_BUDGET: usize = if cfg!(target_os = "ios") {
    104 * 1024
} else {
    208 * 1024
};
pub const UDP_GLOBAL_INGRESS_BUDGET: usize = if cfg!(target_os = "ios") {
    4 << 20
} else {
    32 << 20
};

pub struct UdpSessions {
    map: Mutex<hashlink::LinkedHashMap<SessionKey, Arc<UdpSession>>>,
    evicted_expired: std::sync::atomic::AtomicU64,
    evicted_lru: std::sync::atomic::AtomicU64,
    evicted_per_inbound_quota: std::sync::atomic::AtomicU64,
    /// Per-key single-flight creation locks: concurrent first
    /// packets for one key create exactly one session, while
    /// unrelated keys never serialize behind a slow dial.
    create_locks: Mutex<HashMap<SessionKey, Arc<tokio::sync::Mutex<()>>>>,
    last_class_sweep: Mutex<Option<Instant>>,
    inflight_global: AtomicUsize,
    budget_dropped: AtomicU64,
    /// Session creations (dials) currently in flight.
    dial_inflight: AtomicUsize,
    dial_dropped: AtomicU64,
    pressure_source: Mutex<Option<Arc<AtomicU8>>>,
}

/// RAII ingress-budget reservation; dropping releases the
/// bytes. `session: None` is the pre-dial global
/// reservation (taken before session creation so a flood
/// cannot mint dials/sessions ahead of the budget);
/// `Some` additionally holds per-session bytes.
struct BudgetGuard {
    sessions: Arc<UdpSessions>,
    session: Option<Arc<UdpSession>>,
    bytes: usize,
}

impl BudgetGuard {
    /// Shrink the reservation (batch trimmed to whole
    /// packets), releasing the difference immediately.
    fn shrink_to(&mut self, bytes: usize) {
        if bytes < self.bytes {
            let release = self.bytes - bytes;
            if let Some(session) = &self.session {
                session.inflight_bytes.fetch_sub(release, Ordering::SeqCst);
            }
            self.sessions
                .inflight_global
                .fetch_sub(release, Ordering::SeqCst);
            self.bytes = bytes;
        }
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        if let Some(session) = &self.session {
            session
                .inflight_bytes
                .fetch_sub(self.bytes, Ordering::SeqCst);
        }
        self.sessions
            .inflight_global
            .fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

/// Per-session-only reservation paired with a pre-dial
/// global `BudgetGuard` of the same byte count.
struct SessionBudgetGuard {
    session: Arc<UdpSession>,
    bytes: usize,
}

impl SessionBudgetGuard {
    fn shrink_to(&mut self, bytes: usize) {
        if bytes < self.bytes {
            self.session
                .inflight_bytes
                .fetch_sub(self.bytes - bytes, Ordering::SeqCst);
            self.bytes = bytes;
        }
    }
}

impl Drop for SessionBudgetGuard {
    fn drop(&mut self) {
        self.session
            .inflight_bytes
            .fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

/// In-flight session-creation (dial) cap across all
/// inbounds: first packets for distinct keys each dial;
/// excess creations refuse (counted) instead of spawning
/// unbounded dials behind a slow/blackhole outbound.
pub const UDP_DIAL_INFLIGHT_MAX: usize = 512;

/// Reserve up to `want` bytes against `limit`; returns the
/// granted amount (0..=want) without ever letting the
/// counter exceed the limit.
fn reserve_bytes(counter: &AtomicUsize, want: usize, limit: usize) -> usize {
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        let grant = want.min(limit.saturating_sub(current));
        if grant == 0 {
            return 0;
        }
        match counter.compare_exchange_weak(
            current,
            current + grant,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return grant,
            Err(actual) => current = actual,
        }
    }
}

impl Default for UdpSessions {
    fn default() -> Self {
        Self::new()
    }
}

struct CreateLockGuard {
    sessions: Arc<UdpSessions>,
    key: SessionKey,
    lock: Arc<tokio::sync::Mutex<()>>,
}

impl Drop for CreateLockGuard {
    fn drop(&mut self) {
        self.sessions.release_create_lock(&self.key, &self.lock);
    }
}

/// Batch reply delivery (packetConnectionCopy batch drain),
/// moved up from `adapter::ReplySink::deliver_batch` in
/// Phase 2a so the contract crate does no socket IO: the
/// SOCKS relay socket sends one sendmmsg, GSO-coalesced
/// unless the inbound set `udp_gso: false`; other sinks
/// deliver per packet. Order, batch boundary, error
/// counting and backpressure are unchanged from the
/// adapter implementation.
async fn deliver_reply_batch(reply: &ReplySink, packets: &[(UdpAddr, Vec<u8>)]) {
    match reply {
        ReplySink::Socks {
            socket,
            client,
            disable_gso,
        } if packets.len() > 1 => {
            let encoded: Vec<Vec<u8>> = packets
                .iter()
                .map(|(source, payload)| common::socks_udp_encode(source, payload))
                .collect();
            let batch: Vec<(std::net::SocketAddr, &[u8])> = encoded
                .iter()
                .map(|packet| (*client, packet.as_slice()))
                .collect();
            if net::send_udp_batch(socket, &batch, *disable_gso)
                .await
                .is_err()
            {
                adapter::record_socks_batch_failed(packets.len());
            }
        }
        _ => {
            for (source, payload) in packets {
                reply.deliver(source, payload).await;
            }
        }
    }
}
impl UdpSessions {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(hashlink::LinkedHashMap::new()),
            evicted_expired: std::sync::atomic::AtomicU64::new(0),
            evicted_lru: std::sync::atomic::AtomicU64::new(0),
            evicted_per_inbound_quota: std::sync::atomic::AtomicU64::new(0),
            create_locks: Mutex::new(HashMap::new()),
            last_class_sweep: Mutex::new(None),
            inflight_global: AtomicUsize::new(0),
            budget_dropped: AtomicU64::new(0),
            dial_inflight: AtomicUsize::new(0),
            dial_dropped: AtomicU64::new(0),
            pressure_source: Mutex::new(None),
        }
    }

    pub fn count(&self) -> usize {
        self.map.lock().unwrap().len()
    }

    /// Resident estimate of the NAT session table
    /// (`service.memoryStats` udpStateEstimate component):
    /// bucket array, session structs, key inbound strings
    /// and per-session sent-peer sets. Packet-conn
    /// internals behind each session are not measurable
    /// here and are excluded.
    pub fn state_estimate(&self) -> usize {
        let map = self.map.lock().unwrap();
        let mut total = map.capacity() * (std::mem::size_of::<(SessionKey, Arc<UdpSession>)>() + 1)
            + map
                .iter()
                .map(|(key, session)| {
                    key.inbound.capacity() + std::mem::size_of::<UdpSession>() + {
                        let sent = session.sent.lock().unwrap();
                        sent.addrs.capacity() * (std::mem::size_of::<(String, u16)>() + 1)
                            + sent
                                .addrs
                                .iter()
                                .map(|(host, _)| host.capacity())
                                .sum::<usize>()
                            + sent.ips.capacity() * (std::mem::size_of::<IpAddr>() + 1)
                    }
                })
                .sum::<usize>();
        drop(map);
        let create_locks = self.create_locks.lock().unwrap();
        total += create_locks.capacity()
            * (std::mem::size_of::<(SessionKey, Arc<tokio::sync::Mutex<()>>)>() + 1)
            + create_locks
                .keys()
                .map(|key| key.inbound.capacity())
                .sum::<usize>();
        total
    }

    pub fn stats(&self) -> UdpNatStats {
        use std::sync::atomic::Ordering::Relaxed;
        UdpNatStats {
            evicted_expired: self.evicted_expired.load(Relaxed),
            evicted_lru: self.evicted_lru.load(Relaxed),
            evicted_per_inbound_quota: self.evicted_per_inbound_quota.load(Relaxed),
            budget_dropped: self.budget_dropped.load(Relaxed),
            dial_dropped: self.dial_dropped.load(Relaxed),
            sent_peers_evicted: self
                .map
                .lock()
                .unwrap()
                .values()
                .map(|session| session.sent.lock().unwrap().evicted)
                .sum(),
        }
    }

    /// Wire the host memory-pressure source (oom-killer
    /// state: 0 none, 1 warning, 2 critical) shared with
    /// the TUN stacks. Without it the budget stays at the
    /// full values.
    pub fn set_pressure_source(&self, source: Arc<AtomicU8>) {
        *self.pressure_source.lock().unwrap() = Some(source);
    }

    /// (per-session, global) ingress limits at the current
    /// memory pressure: warning halves, critical zeroes.
    fn budget_limits(&self) -> (usize, usize) {
        let pressure = self
            .pressure_source
            .lock()
            .unwrap()
            .as_ref()
            .map(|source| source.load(Ordering::SeqCst))
            .unwrap_or(0);
        match pressure {
            0 => (UDP_SESSION_INGRESS_BUDGET, UDP_GLOBAL_INGRESS_BUDGET),
            1 => (
                UDP_SESSION_INGRESS_BUDGET / 2,
                UDP_GLOBAL_INGRESS_BUDGET / 2,
            ),
            _ => (0, 0),
        }
    }

    /// Reserve up to `want` global ingress bytes BEFORE
    /// session creation/dial. Granted may be partial
    /// (batch callers trim); single-packet callers require
    /// the full payload.
    fn reserve_global(self: &Arc<Self>, want: usize) -> Option<BudgetGuard> {
        let (_, global_limit) = self.budget_limits();
        let granted = reserve_bytes(&self.inflight_global, want, global_limit);
        if granted == 0 {
            return None;
        }
        Some(BudgetGuard {
            sessions: self.clone(),
            session: None,
            bytes: granted,
        })
    }

    /// Reserve up to `want` per-session bytes (paired with
    /// a pre-dial global reservation).
    fn reserve_session(
        &self,
        session: &Arc<UdpSession>,
        want: usize,
    ) -> Option<SessionBudgetGuard> {
        let (session_limit, _) = self.budget_limits();
        let granted = reserve_bytes(&session.inflight_bytes, want, session_limit);
        if granted == 0 {
            return None;
        }
        Some(SessionBudgetGuard {
            session: session.clone(),
            bytes: granted,
        })
    }

    pub fn close_all(&self) {
        let sessions: Vec<Arc<UdpSession>> =
            self.map.lock().unwrap().drain().map(|(_, v)| v).collect();
        for session in sessions {
            session.close();
        }
    }

    fn key(inbound: &str, src: (IpAddr, u16), dst: &UdpAddr, mapping: NatBehavior) -> SessionKey {
        SessionKey {
            inbound: inbound.to_string(),
            src,
            dst_ip: match mapping {
                NatBehavior::EndpointIndependent => None,
                _ => dst.ip(),
            },
            dst_port: match mapping {
                NatBehavior::AddressAndPortDependent => Some(dst.port),
                _ => None,
            },
            egress_class: match (mapping, dst.ip()) {
                (NatBehavior::EndpointIndependent, Some(ip)) => platform::classify_egress(ip),
                _ => 0,
            },
        }
    }

    /// Close sessions whose egress interface vanished
    /// (sing-tun updateInterfaces). Throttled by the egress
    /// table refresh; called on forward.
    fn close_vanished_classes(&self) {
        {
            let mut last = self.last_class_sweep.lock().unwrap();
            if last.is_some_and(|at| at.elapsed() < Duration::from_secs(5)) {
                return;
            }
            *last = Some(Instant::now());
        }
        let live: Vec<u32> = platform::egress_prefixes(false)
            .iter()
            .map(|prefix| prefix.interface_index)
            .collect();
        let mut map = self.map.lock().unwrap();
        let vanished: Vec<SessionKey> = map
            .keys()
            .filter(|key| key.egress_class != 0 && !live.contains(&key.egress_class))
            .cloned()
            .collect();
        for key in vanished {
            if let Some(session) = map.remove(&key) {
                session.close();
            }
        }
    }

    /// Forward one client packet. `create` builds the routed packet
    /// connection for a new session (route evaluation happens
    /// there, once per session). `nat_max` 0 = sing-tun default
    /// 16384.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward<F, Fut>(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        timeout: Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        mut reply: impl FnMut() -> ReplySink,
        mut create: F,
    ) -> Result<(), CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<PacketConn, CoreError>>,
    {
        // Critical memory pressure zeroes the budget: drop
        // before session creation so a flood cannot mint
        // sessions/dials either. A single packet larger
        // than the (possibly halved) session budget can
        // never be admitted.
        if payload.len() > self.budget_limits().0 {
            self.budget_dropped.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
        // Reserve the global budget BEFORE session
        // creation: previously the reservation happened
        // after the dial, so a first-packet flood minted
        // sessions/dials ahead of any budget accounting.
        let Some(_global_budget) = self
            .reserve_global(payload.len())
            .filter(|guard| guard.bytes >= payload.len())
        else {
            self.budget_dropped.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        };
        // One retry on a fresh session when the acquired
        // session was closed/expired in the acquire->send
        // window (expiry boundary race): the first packet of
        // a burst must not be lost to a session another
        // request just retired.
        for attempt in 0..2 {
            let (key, session) = self
                .acquire_session(
                    inbound,
                    src,
                    dst,
                    timeout,
                    mapping,
                    filtering,
                    nat_max,
                    reply(),
                    &mut create,
                )
                .await?;
            if session.closed.load(Ordering::SeqCst) && attempt == 0 {
                self.evict(&key, &session);
                continue;
            }
            // Per-session budget (global already reserved
            // pre-dial above): concurrent forwards for this
            // session share the cap; a packet that cannot
            // reserve its full payload drops.
            let Some(_budget) = self
                .reserve_session(&session, payload.len())
                .filter(|guard| guard.bytes >= payload.len())
            else {
                self.budget_dropped.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            };
            session.sent.lock().unwrap().record(dst);
            match session.conn.send_to(payload, dst).await {
                Ok(()) => {
                    self.touch_session(&key, &session);
                    return Ok(());
                }
                Err(e) => {
                    let retired = session.closed.load(Ordering::SeqCst);
                    self.evict(&key, &session);
                    if retired && attempt == 0 {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        unreachable!("retry loop returns on second attempt")
    }

    /// Forward a batch of already-queued client packets for
    /// one session (packetConnectionCopy batch drain; the
    /// caller groups by session key, the key comes from the
    /// first destination). The direct conn writes one
    /// sendmmsg/GSO batch; protocol conns send per packet.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_batch<F, Fut>(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        packets: &[(UdpAddr, Vec<u8>)],
        timeout: Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        mut reply: impl FnMut() -> ReplySink,
        mut create: F,
    ) -> Result<(), CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<PacketConn, CoreError>>,
    {
        let Some((first_dst, _)) = packets.first() else {
            return Ok(());
        };
        if self.budget_limits().0 == 0 {
            self.budget_dropped
                .fetch_add(packets.len() as u64, Ordering::SeqCst);
            return Ok(());
        }
        // Pre-dial global reservation for the whole batch
        // (partial grant trims the batch below, as before).
        let batch_want: usize = packets.iter().map(|(_, payload)| payload.len()).sum();
        let Some(mut global_budget) = self.reserve_global(batch_want) else {
            self.budget_dropped
                .fetch_add(packets.len() as u64, Ordering::SeqCst);
            return Ok(());
        };
        // Same expiry-boundary retry as `forward`, but only
        // when the session was already closed before the
        // batch send started: a failed batch may have sent
        // part of it, so it is never replayed.
        for attempt in 0..2 {
            let (key, session) = self
                .acquire_session(
                    inbound,
                    src,
                    first_dst,
                    timeout,
                    mapping,
                    filtering,
                    nat_max,
                    reply(),
                    &mut create,
                )
                .await?;
            if session.closed.load(Ordering::SeqCst) && attempt == 0 {
                self.evict(&key, &session);
                continue;
            }
            // Byte budget: send only the whole-packet
            // prefix that fits the granted reservation;
            // the tail drops (counted), never queues.
            let want = global_budget.bytes;
            let Some(mut budget) = self.reserve_session(&session, want) else {
                self.budget_dropped
                    .fetch_add(packets.len() as u64, Ordering::SeqCst);
                return Ok(());
            };
            let mut admitted = 0usize;
            let mut admitted_bytes = 0usize;
            for (_, payload) in packets {
                if admitted_bytes + payload.len() > budget.bytes {
                    break;
                }
                admitted_bytes += payload.len();
                admitted += 1;
            }
            if admitted == 0 {
                self.budget_dropped
                    .fetch_add(packets.len() as u64, Ordering::SeqCst);
                return Ok(());
            }
            if admitted < packets.len() {
                self.budget_dropped
                    .fetch_add((packets.len() - admitted) as u64, Ordering::SeqCst);
            }
            budget.shrink_to(admitted_bytes);
            global_budget.shrink_to(admitted_bytes);
            let packets = &packets[..admitted];
            {
                let mut sent = session.sent.lock().unwrap();
                for (dst, _) in packets {
                    sent.record(dst);
                }
            }
            return match session.conn.send_batch(packets).await {
                Ok(()) => {
                    self.touch_session(&key, &session);
                    Ok(())
                }
                Err(e) => {
                    self.evict(&key, &session);
                    Err(e)
                }
            };
        }
        unreachable!("retry loop returns on second attempt")
    }

    // Keep successful traffic in access order. Stale replies must never
    // promote a replacement session that happens to share its key.
    fn touch_session(&self, key: &SessionKey, session: &Arc<UdpSession>) {
        let mut map = self.map.lock().unwrap();
        if map
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            session.touch();
            map.to_back(key);
        }
    }

    fn evict(&self, key: &SessionKey, session: &Arc<UdpSession>) {
        session.close();
        let mut map = self.map.lock().unwrap();
        if map
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            map.remove(key);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn acquire_session<F, Fut>(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        timeout: Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply_sink: ReplySink,
        create: &mut F,
    ) -> Result<(SessionKey, Arc<UdpSession>), CoreError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<PacketConn, CoreError>>,
    {
        self.close_vanished_classes();
        let key = Self::key(inbound, src, dst, mapping);
        // The reply sink is refreshed on every packet: an
        // endpoint-independent session outlives the per-packet
        // return channel that created it (TProxy binds a
        // write-back per original destination), and replies
        // carry their real source, so the latest sink can
        // write back from the correct address.
        let existing = {
            let map = self.map.lock().unwrap();
            map.get(&key).cloned().filter(|s| !s.expired())
        };
        let session = match existing {
            Some(session) => {
                *session.reply.lock().unwrap() = reply_sink;
                session
            }
            None => {
                let create_lock = {
                    let mut locks = self.create_locks.lock().unwrap();
                    locks
                        .entry(key.clone())
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                        .clone()
                };
                // RAII: dropping (including future cancellation
                // while waiting or creating) releases the map
                // entry when this was the last holder.
                // The guard owns the only local Arc clone:
                // keeping a second clone in this frame would
                // inflate the strong count at guard drop and
                // the entry would never be removed.
                let lock_guard = CreateLockGuard {
                    sessions: self.clone(),
                    key: key.clone(),
                    lock: create_lock,
                };
                let guard = lock_guard.lock.lock().await;
                let existing = {
                    let map = self.map.lock().unwrap();
                    map.get(&key).cloned().filter(|s| !s.expired())
                };
                let session = match existing {
                    Some(session) => {
                        *session.reply.lock().unwrap() = reply_sink;
                        session
                    }
                    None => {
                        // In-flight dial cap: refuse new
                        // session creation (counted) rather
                        // than queueing unbounded dials.
                        if self.dial_inflight.fetch_add(1, Ordering::SeqCst)
                            >= UDP_DIAL_INFLIGHT_MAX
                        {
                            self.dial_inflight.fetch_sub(1, Ordering::SeqCst);
                            self.dial_dropped.fetch_add(1, Ordering::SeqCst);
                            drop(guard);
                            return Err(common::msg("udp session dial admission limit reached"));
                        }
                        struct DialGuard<'a>(&'a AtomicUsize);
                        impl Drop for DialGuard<'_> {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        let _dial_guard = DialGuard(&self.dial_inflight);
                        let conn = match create().await {
                            Ok(conn) => Arc::new(conn),
                            Err(e) => {
                                drop(guard);
                                return Err(e);
                            }
                        };
                        let session = Arc::new(UdpSession {
                            conn,
                            last_active: Mutex::new(Instant::now()),
                            timeout,
                            sent: Mutex::new(SentPeers::default()),
                            filtering,
                            reply: Mutex::new(reply_sink),
                            closed: AtomicBool::new(false),
                            close_notify: Notify::new(),
                            inflight_bytes: AtomicUsize::new(0),
                        });
                        {
                            let mut map = self.map.lock().unwrap();
                            if let Some(old) = map.insert(key.clone(), session.clone()) {
                                old.close();
                            }
                            // Exact LRU like sing-tun freelru. One overflow
                            // retires one mapping without sorting the table.
                            let max = if nat_max == 0 {
                                DEFAULT_NAT_MAX
                            } else {
                                nat_max as usize
                            };
                            while map.len() > max {
                                let (_, old) = map.pop_front().expect("over capacity");
                                let counter = if old.expired() {
                                    &self.evicted_expired
                                } else {
                                    &self.evicted_lru
                                };
                                counter.fetch_add(1, Ordering::Relaxed);
                                old.close();
                            }
                        }
                        self.spawn_reply_loop(key.clone(), session.clone());
                        session
                    }
                };
                drop(guard);
                session
            }
        };
        Ok((key, session))
    }

    /// Drop a per-key creation lock once no waiter holds it.
    /// While waiters remain the entry stays, so a new caller
    /// joins the same single-flight instead of racing it; the
    /// last holder (RAII guard, so cancellation counts too)
    /// removes it. Strong count 2 = map entry + dropping
    /// guard.
    fn release_create_lock(&self, key: &SessionKey, lock: &Arc<tokio::sync::Mutex<()>>) {
        let mut locks = self.create_locks.lock().unwrap();
        if locks
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, lock))
            && Arc::strong_count(lock) <= 2
        {
            locks.remove(key);
        }
    }

    fn spawn_reply_loop(self: &Arc<Self>, key: SessionKey, session: Arc<UdpSession>) {
        let sessions = self.clone();
        runtime::spawn_scoped(async move {
            loop {
                if session.expired() {
                    break;
                }
                let remaining = session
                    .timeout
                    .saturating_sub(session.last_active.lock().unwrap().elapsed());
                tokio::select! {
                    _ = session.wait_closed() => break,
                    result = tokio::time::timeout(remaining, session.conn.recv_batch(64)) => {
                        match result {
                            Ok(Ok(mut batch)) => {
                                // Batch-drain already-queued
                                // replies (packetConnectionCopy
                                // read-waiter batch): the direct
                                // conn drains with one recvmmsg,
                                // other datagram conns compose
                                // recv + try_recv, stream conns
                                // return a single datagram.
                                batch.retain(|(source, _)| {
                                    session.sent.lock().unwrap().allow(source, session.filtering)
                                });
                                if !batch.is_empty() {
                                    sessions.touch_session(&key,&session);
                                    let reply = session.reply.lock().unwrap().clone();
                                    deliver_reply_batch(&reply, &batch).await;
                                }
                            }
                            Ok(Err(_)) => break,
                            Err(_) => continue, // re-check expiry
                        }
                    }
                }
            }
            session.close();
            let mut map = sessions.map.lock().unwrap();
            if map
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &session))
            {
                map.remove(&key);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adapter::channel_pair;
    use common::msg;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn nat_session_mapping_filtering_and_expiry() {
        let sessions = Arc::new(UdpSessions::new());
        let (conn, reply_inject, mut sent_rx) = channel_pair();
        let conn = std::sync::Mutex::new(Some(conn));
        let (reply_tx, mut reply_rx) = mpsc::channel(16);
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        let dst = UdpAddr::new("8.8.8.8", 53);
        let forward = |sessions: Arc<UdpSessions>,
                       dst: UdpAddr,
                       payload: &'static [u8],
                       reply_tx: mpsc::Sender<(UdpAddr, Vec<u8>)>| async move {
            sessions
                .forward(
                    "tun-in",
                    src,
                    &dst,
                    payload,
                    Duration::from_millis(300),
                    NatBehavior::EndpointIndependent,
                    NatBehavior::AddressAndPortDependent,
                    0,
                    || ReplySink::Channel(reply_tx.clone()),
                    || async { Err(msg("must reuse session")) },
                )
                .await
        };
        // First packet creates the session.
        sessions
            .forward(
                "tun-in",
                src,
                &dst,
                b"one",
                Duration::from_millis(300),
                NatBehavior::EndpointIndependent,
                NatBehavior::AddressAndPortDependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || async { Ok(conn.lock().unwrap().take().unwrap()) },
            )
            .await
            .unwrap();
        // Second destination reuses the endpoint-independent session.
        forward(
            sessions.clone(),
            UdpAddr::new("1.1.1.1", 53),
            b"two",
            reply_tx.clone(),
        )
        .await
        .unwrap();
        assert_eq!(sent_rx.recv().await.unwrap().1, b"one");
        assert_eq!(sent_rx.recv().await.unwrap().1, b"two");
        assert_eq!(sessions.count(), 1);
        // Filtering: reply from an uncontacted peer is dropped,
        // reply from a contacted peer is delivered.
        reply_inject
            .send((UdpAddr::new("9.9.9.9", 53), b"bad".to_vec()))
            .await
            .unwrap();
        reply_inject
            .send((UdpAddr::new("8.8.8.8", 53), b"good".to_vec()))
            .await
            .unwrap();
        let (source, payload) = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, UdpAddr::new("8.8.8.8", 53));
        assert_eq!(payload, b"good");
        // Idle expiry removes the session.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(sessions.count(), 0);
    }
    #[tokio::test]
    async fn send_failure_evicts_session() {
        let sessions = Arc::new(UdpSessions::new());
        let (conn, _reply_inject, sent_rx) = channel_pair();
        let conn = std::sync::Mutex::new(Some(conn));
        let (reply_tx, _reply_rx) = mpsc::channel(16);
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        let dst = UdpAddr::new("8.8.8.8", 53);
        let make = |conn: &std::sync::Mutex<Option<PacketConn>>| {
            let conn = std::sync::Mutex::new(conn.lock().unwrap().take());
            move || {
                let conn = conn.lock().unwrap().take().unwrap();
                async move { Ok(conn) }
            }
        };
        sessions
            .forward(
                "tun-in",
                src,
                &dst,
                b"one",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                make(&conn),
            )
            .await
            .unwrap();
        assert_eq!(sessions.count(), 1);
        // Kill the packet conn's send side: the next forward
        // must fail AND evict, not keep a blackhole session.
        drop(sent_rx);
        let result = sessions
            .forward(
                "tun-in",
                src,
                &dst,
                b"two",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || async { Err(msg("must reuse session")) },
            )
            .await;
        assert!(result.is_err());
        assert_eq!(sessions.count(), 0);
    }

    #[tokio::test]
    async fn nat_capacity_cap_and_concurrent_creation() {
        // Cap: nat_max=2 with 5 sources leaves at most 2
        // sessions; concurrent first packets for the same key
        // create exactly one session.
        let sessions = Arc::new(UdpSessions::new());
        let dst = UdpAddr::new("8.8.8.8", 53);
        let mut keep_alive = Vec::new();
        for i in 0..5u16 {
            let (conn, inject, sent) = channel_pair();
            keep_alive.push((inject, sent));
            let conn = std::sync::Mutex::new(Some(conn));
            let (reply_tx, _reply_rx) = mpsc::channel(16);
            sessions
                .forward(
                    "tun-in",
                    ("10.0.0.2".parse().unwrap(), 20000 + i),
                    &dst,
                    b"x",
                    Duration::from_secs(30),
                    NatBehavior::EndpointIndependent,
                    NatBehavior::EndpointIndependent,
                    2,
                    || ReplySink::Channel(reply_tx.clone()),
                    || async { Ok(conn.lock().unwrap().take().unwrap()) },
                )
                .await
                .unwrap();
            assert!(sessions.count() <= 2, "cap exceeded: {}", sessions.count());
        }
        assert_eq!(sessions.count(), 2);

        let sessions = Arc::new(UdpSessions::new());
        let created = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let sessions = sessions.clone();
            let created = created.clone();
            let dst = dst.clone();
            tasks.push(runtime::spawn_scoped(async move {
                let (reply_tx, _reply_rx) = mpsc::channel(16);
                sessions
                    .forward(
                        "tun-in",
                        ("10.0.0.2".parse().unwrap(), 21000),
                        &dst,
                        b"x",
                        Duration::from_secs(30),
                        NatBehavior::EndpointIndependent,
                        NatBehavior::EndpointIndependent,
                        0,
                        || ReplySink::Channel(reply_tx.clone()),
                        || async {
                            created.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            let (conn, inject, sent) = channel_pair();
                            // Keep both channel ends alive: dropping
                            // inject ends the reply loop and evicts
                            // the session, dropping sent fails sends.
                            runtime::spawn_scoped(async move {
                                let _inject = inject;
                                let mut sent = sent;
                                while sent.recv().await.is_some() {}
                            });
                            Ok(conn)
                        },
                    )
                    .await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        assert_eq!(created.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(sessions.count(), 1);
    }

    #[tokio::test]
    async fn multi_destination_replies_keep_source_and_latest_sink() {
        // External review: one endpoint-independent session, two
        // destinations, per-packet reply channels (TProxy shape).
        // Replies must arrive with each destination's own source
        // on the latest sink, not the first packet's channel.
        let sessions = Arc::new(UdpSessions::new());
        let (conn, reply_inject, mut sent_rx) = channel_pair();
        let conn = std::sync::Mutex::new(Some(conn));
        let (tx1, mut rx1) = mpsc::channel(16);
        let (tx2, mut rx2) = mpsc::channel(16);
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        sessions
            .forward(
                "tproxy-in",
                src,
                &UdpAddr::new("8.8.8.8", 53),
                b"one",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(tx1.clone()),
                || async { Ok(conn.lock().unwrap().take().unwrap()) },
            )
            .await
            .unwrap();
        sessions
            .forward(
                "tproxy-in",
                src,
                &UdpAddr::new("1.1.1.1", 53),
                b"two",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(tx2.clone()),
                || async { Err(msg("must reuse session")) },
            )
            .await
            .unwrap();
        assert_eq!(sent_rx.recv().await.unwrap().1, b"one");
        assert_eq!(sent_rx.recv().await.unwrap().1, b"two");
        reply_inject
            .send((UdpAddr::new("1.1.1.1", 53), b"r2".to_vec()))
            .await
            .unwrap();
        reply_inject
            .send((UdpAddr::new("8.8.8.8", 53), b"r1".to_vec()))
            .await
            .unwrap();
        let (source, payload) = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (source, payload.as_slice()),
            (UdpAddr::new("1.1.1.1", 53), b"r2".as_slice())
        );
        let (source, payload) = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (source, payload.as_slice()),
            (UdpAddr::new("8.8.8.8", 53), b"r1".as_slice())
        );
        assert!(rx1.try_recv().is_err(), "stale first sink must not receive");
    }

    #[tokio::test]
    async fn unrelated_keys_create_concurrently() {
        // External review: a slow dial for one key must not block
        // session creation for an unrelated key.
        let sessions = Arc::new(UdpSessions::new());
        let gate = Arc::new(Notify::new());
        let slow = {
            let sessions = sessions.clone();
            let gate = gate.clone();
            runtime::spawn_scoped(async move {
                let (reply_tx, _reply_rx) = mpsc::channel(16);
                sessions
                    .forward(
                        "tun-in",
                        ("10.0.0.2".parse().unwrap(), 31001),
                        &UdpAddr::new("8.8.8.8", 53),
                        b"slow",
                        Duration::from_secs(30),
                        NatBehavior::EndpointIndependent,
                        NatBehavior::EndpointIndependent,
                        0,
                        || ReplySink::Channel(reply_tx.clone()),
                        || {
                            let gate = gate.clone();
                            async move {
                                gate.notified().await;
                                let (conn, inject, mut sent) = channel_pair();
                                runtime::spawn_scoped(async move {
                                    let _inject = inject;
                                    while sent.recv().await.is_some() {}
                                });
                                Ok(conn)
                            }
                        },
                    )
                    .await
            })
        };
        // Let the slow creation reach its dial.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (reply_tx, _reply_rx) = mpsc::channel(16);
        let fast = tokio::time::timeout(
            Duration::from_secs(2),
            sessions.forward(
                "tun-in",
                ("10.0.0.2".parse().unwrap(), 31002),
                &UdpAddr::new("1.1.1.1", 53),
                b"fast",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || async {
                    let (conn, inject, mut sent) = channel_pair();
                    runtime::spawn_scoped(async move {
                        let _inject = inject;
                        while sent.recv().await.is_some() {}
                    });
                    Ok(conn)
                },
            ),
        )
        .await;
        assert!(fast.is_ok(), "unrelated key blocked behind slow create");
        fast.unwrap().unwrap();
        gate.notify_waiters();
        slow.await.unwrap().unwrap();
        assert_eq!(sessions.count(), 2);
    }

    #[tokio::test]
    async fn forward_batch_and_reply_batch_drain() {
        // OUT-22 consumer: queued client packets go through
        // one send_batch, queued replies drain into one
        // deliver_batch.
        let sessions = Arc::new(UdpSessions::new());
        let (conn, reply_inject, mut sent_rx) = channel_pair();
        let conn = std::sync::Mutex::new(Some(conn));
        let (reply_tx, mut reply_rx) = mpsc::channel(16);
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        let dst = UdpAddr::new("8.8.8.8", 53);
        let packets: Vec<(UdpAddr, Vec<u8>)> =
            (0..3).map(|i| (dst.clone(), vec![i as u8; 8])).collect();
        sessions
            .forward_batch(
                "socks-in",
                src,
                &packets,
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || async { Ok(conn.lock().unwrap().take().unwrap()) },
            )
            .await
            .unwrap();
        for i in 0..3 {
            assert_eq!(sent_rx.recv().await.unwrap().1, vec![i as u8; 8]);
        }
        for i in 0..3 {
            reply_inject
                .send((dst.clone(), vec![10 + i as u8; 8]))
                .await
                .unwrap();
        }
        for i in 0..3 {
            let (_, payload) = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(payload, vec![10 + i as u8; 8]);
        }
    }

    #[tokio::test]
    async fn wait_closed_after_close_returns_immediately() {
        // notify_waiters stores no permit: a close that lands
        // before the waiter registers must still wake it via
        // the closed-flag re-check, not the UDP timeout.
        let sessions = Arc::new(UdpSessions::new());
        let (conn, _inject, _sent) = channel_pair();
        let conn = std::sync::Mutex::new(Some(conn));
        let (reply_tx, _reply_rx) = mpsc::channel(16);
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        sessions
            .forward(
                "tun-in",
                src,
                &UdpAddr::new("8.8.8.8", 53),
                b"one",
                Duration::from_secs(300),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || async { Ok(conn.lock().unwrap().take().unwrap()) },
            )
            .await
            .unwrap();
        let session = sessions
            .map
            .lock()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone();
        session.close();
        tokio::time::timeout(Duration::from_secs(1), session.wait_closed())
            .await
            .expect("wait_closed missed the close");
        // Reply loop exits promptly despite the 300s timeout:
        // a reply injected after close is not delivered.
        sessions.close_all();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(sessions.count(), 0);
    }

    #[tokio::test]
    async fn expired_session_concurrent_burst_all_succeed() {
        // Short timeout, then a concurrent burst at the expiry
        // boundary: exactly one replacement session is created
        // and no first packet is lost to the retired session.
        let sessions = Arc::new(UdpSessions::new());
        let created = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        let dst = UdpAddr::new("8.8.8.8", 53);
        let make_create = |created: Arc<std::sync::atomic::AtomicUsize>| {
            move || {
                let created = created.clone();
                async move {
                    created.fetch_add(1, Ordering::SeqCst);
                    let (conn, inject, mut sent) = channel_pair();
                    runtime::spawn_scoped(async move {
                        let _inject = inject;
                        while sent.recv().await.is_some() {}
                    });
                    Ok(conn)
                }
            }
        };
        let (reply_tx, _reply_rx) = mpsc::channel(64);
        sessions
            .forward(
                "tun-in",
                src,
                &dst,
                b"first",
                Duration::from_millis(80),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                {
                    let reply_tx = reply_tx.clone();
                    move || ReplySink::Channel(reply_tx.clone())
                },
                make_create(created.clone()),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let sessions = sessions.clone();
            let dst = dst.clone();
            let reply_tx = reply_tx.clone();
            let create = make_create(created.clone());
            tasks.push(runtime::spawn_scoped(async move {
                sessions
                    .forward(
                        "tun-in",
                        src,
                        &dst,
                        b"burst",
                        Duration::from_secs(30),
                        NatBehavior::EndpointIndependent,
                        NatBehavior::EndpointIndependent,
                        0,
                        move || ReplySink::Channel(reply_tx.clone()),
                        create,
                    )
                    .await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        assert_eq!(created.load(Ordering::SeqCst), 2);
        assert_eq!(sessions.count(), 1);
    }

    #[tokio::test]
    async fn delayed_reply_after_sink_replacement_keeps_source() {
        // DNS packet first (sink1), QUIC packet second (sink2
        // replaces it); QUIC reply arrives first, delayed DNS
        // reply after: both land on sink2 with own sources.
        let sessions = Arc::new(UdpSessions::new());
        let (conn, reply_inject, mut sent_rx) = channel_pair();
        let conn = std::sync::Mutex::new(Some(conn));
        let (tx1, mut rx1) = mpsc::channel(16);
        let (tx2, mut rx2) = mpsc::channel(16);
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        sessions
            .forward(
                "ss-in",
                src,
                &UdpAddr::new("8.8.8.8", 53),
                b"dns",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(tx1.clone()),
                || async { Ok(conn.lock().unwrap().take().unwrap()) },
            )
            .await
            .unwrap();
        sessions
            .forward(
                "ss-in",
                src,
                &UdpAddr::new("1.1.1.1", 443),
                b"quic",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(tx2.clone()),
                || async { Err(msg("must reuse session")) },
            )
            .await
            .unwrap();
        assert_eq!(sent_rx.recv().await.unwrap().1, b"dns");
        assert_eq!(sent_rx.recv().await.unwrap().1, b"quic");
        reply_inject
            .send((UdpAddr::new("1.1.1.1", 443), b"quic-r".to_vec()))
            .await
            .unwrap();
        reply_inject
            .send((UdpAddr::new("8.8.8.8", 53), b"dns-r".to_vec()))
            .await
            .unwrap();
        for (want_src, want) in [
            (UdpAddr::new("1.1.1.1", 443), b"quic-r".as_slice()),
            (UdpAddr::new("8.8.8.8", 53), b"dns-r".as_slice()),
        ] {
            let (source, payload) = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!((source, payload.as_slice()), (want_src, want));
        }
        assert!(rx1.try_recv().is_err());
    }

    #[tokio::test]
    async fn udp_connect_pins_destination_and_filters_replies() {
        // R2: ConnectedPacket writes ignore the per-packet
        // destination and replies from other peers never
        // surface (route/conn.go UDPConnect).
        let (conn, reply_inject, mut sent_rx) = channel_pair();
        let bound = UdpAddr::new("1.2.3.4", 53);
        let conn = adapter::ConnectedPacket::wrap(conn, bound.clone());
        conn.send_to(b"query", &UdpAddr::new("9.9.9.9", 9999))
            .await
            .unwrap();
        let (sent_dst, _) = sent_rx.recv().await.unwrap();
        assert_eq!(sent_dst, bound);
        reply_inject
            .send((UdpAddr::new("9.9.9.9", 53), b"bad".to_vec()))
            .await
            .unwrap();
        reply_inject
            .send((bound.clone(), b"good".to_vec()))
            .await
            .unwrap();
        let (source, payload) = tokio::time::timeout(Duration::from_secs(2), conn.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, bound);
        assert_eq!(payload, b"good");
    }

    #[tokio::test]
    async fn cancelled_create_releases_create_lock() {
        // External review 37: cancelling acquire while create()
        // is pending must not leak the create_locks entry.
        let sessions = Arc::new(UdpSessions::new());
        let (reply_tx, _reply_rx) = mpsc::channel(16);
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        let dst = UdpAddr::new("8.8.8.8", 53);
        let result = tokio::time::timeout(
            Duration::from_millis(50),
            sessions.forward(
                "tun-in",
                src,
                &dst,
                b"one",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Err(msg("never"))
                },
            ),
        )
        .await;
        assert!(result.is_err(), "create must still be pending");
        assert_eq!(sessions.create_locks.lock().unwrap().len(), 0);
        assert_eq!(sessions.count(), 0);
    }

    #[tokio::test]
    async fn batch114_nat_single_overflow_recycles_one_mapping() {
        let sessions = Arc::new(UdpSessions::new());
        let (reply_tx, _reply_rx) = mpsc::channel(16);
        let mut peers = Vec::new();
        for i in 0..17u16 {
            let (conn, inject, sent) = channel_pair();
            peers.push((inject, sent));
            let conn = std::sync::Mutex::new(Some(conn));
            sessions
                .forward(
                    "tun-in",
                    ("192.0.2.2".parse().unwrap(), 20000 + i),
                    &UdpAddr::new("192.0.2.53", 53),
                    b"x",
                    Duration::from_secs(300),
                    NatBehavior::EndpointIndependent,
                    NatBehavior::EndpointIndependent,
                    16,
                    || ReplySink::Channel(reply_tx.clone()),
                    || {
                        let conn = conn.lock().unwrap().take().unwrap();
                        async move { Ok(conn) }
                    },
                )
                .await
                .unwrap();
        }
        assert_eq!(sessions.count(), 16);
        let key = |port| {
            UdpSessions::key(
                "tun-in",
                ("192.0.2.2".parse().unwrap(), port),
                &UdpAddr::new("192.0.2.53", 53),
                NatBehavior::EndpointIndependent,
            )
        };
        assert!(!sessions.map.lock().unwrap().contains_key(&key(20000)));
        assert!(sessions.map.lock().unwrap().contains_key(&key(20001)));
        let stats = sessions.stats();
        assert_eq!(stats.evicted_lru + stats.evicted_per_inbound_quota, 1);
        sessions.close_all();
        assert_eq!(sessions.count(), 0);
    }

    #[tokio::test]
    async fn nat_cap_evicts_lru_and_counts() {
        // External review 39: over-cap inserts evict oldest
        // and count the evictions.
        let sessions = Arc::new(UdpSessions::new());
        let (reply_tx, _reply_rx) = mpsc::channel(16);
        for i in 0..20u16 {
            let (conn, reply_inject, sent_rx) = channel_pair();
            // Keep channel ends alive so reply loops stay up.
            tokio::spawn(async move {
                let _keep = (reply_inject, sent_rx);
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
            let conn = std::sync::Mutex::new(Some(conn));
            sessions
                .forward(
                    "tun-in",
                    ("10.0.0.2".parse().unwrap(), 20000 + i),
                    &UdpAddr::new("8.8.8.8", 53),
                    b"x",
                    Duration::from_secs(300),
                    NatBehavior::EndpointIndependent,
                    NatBehavior::EndpointIndependent,
                    16,
                    || ReplySink::Channel(reply_tx.clone()),
                    || {
                        let conn = conn.lock().unwrap().take().unwrap();
                        async move { Ok(conn) }
                    },
                )
                .await
                .unwrap();
        }
        assert!(sessions.count() <= 16, "count {}", sessions.count());
        let stats = sessions.stats();
        assert!(
            stats.evicted_lru + stats.evicted_expired + stats.evicted_per_inbound_quota >= 4,
            "stats {stats:?}"
        );
        sessions.close_all();
    }

    /// B-T5: route/splice.go packetTimeout — route-action
    /// udp_timeout, else sniffed-protocol timeout, else
    /// port-protocol timeout; the inbound session timeout
    /// caps the result (two independent layers upstream:
    /// inbound UDP NAT timeout + router packet canceler).
    #[test]
    fn packet_timeout_sniffed_protocol_and_inbound_cap() {
        let inbound = Duration::from_secs(300);
        // Route timeout longer than inbound cap: capped.
        assert_eq!(
            packet_timeout(Some(Duration::from_secs(600)), None, 1234, inbound),
            inbound
        );
        // Route timeout shorter: wins.
        assert_eq!(
            packet_timeout(Some(Duration::from_secs(60)), Some("quic"), 443, inbound),
            Duration::from_secs(60)
        );
        // Sniffed protocol respected on a non-standard port.
        assert_eq!(
            packet_timeout(None, Some("quic"), 1234, inbound),
            Duration::from_secs(30)
        );
        assert_eq!(
            packet_timeout(None, Some("dtls"), 1234, inbound),
            Duration::from_secs(30)
        );
        // Sniffed protocol wins over the port protocol.
        assert_eq!(
            packet_timeout(None, Some("dns"), 443, inbound),
            Duration::from_secs(10)
        );
        // No sniff: port protocol.
        assert_eq!(
            packet_timeout(None, None, 53, inbound),
            Duration::from_secs(10)
        );
        assert_eq!(
            packet_timeout(None, None, 443, inbound),
            Duration::from_secs(30)
        );
        // Neither: inbound timeout.
        assert_eq!(packet_timeout(None, None, 1234, inbound), inbound);
        // Unknown sniffed protocol: no protocol timeout
        // upstream (ProtocolTimeouts miss = 0), inbound cap.
        assert_eq!(packet_timeout(None, Some("tls"), 1234, inbound), inbound);
    }

    #[tokio::test]
    async fn ingress_byte_budget_batch_trim_and_pressure() {
        let sessions = Arc::new(UdpSessions::new());
        let (conn, _inject, mut sent_rx) = channel_pair();
        let conn = std::sync::Mutex::new(Some(conn));
        let (reply_tx, _reply_rx) = mpsc::channel(16);
        let src: (IpAddr, u16) = ("10.0.0.2".parse().unwrap(), 12345);
        let dst = UdpAddr::new("8.8.8.8", 53);
        // 4 x 100KiB against the 208KiB session budget:
        // only the first two packets are admitted.
        let packets: Vec<(UdpAddr, Vec<u8>)> = (0..4)
            .map(|_| (dst.clone(), vec![7u8; 100 * 1024]))
            .collect();
        sessions
            .forward_batch(
                "tun-in",
                src,
                &packets,
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || {
                    let conn = conn.lock().unwrap().take().unwrap();
                    async move { Ok(conn) }
                },
            )
            .await
            .unwrap();
        assert_eq!(sent_rx.recv().await.unwrap().1.len(), 100 * 1024);
        assert_eq!(sent_rx.recv().await.unwrap().1.len(), 100 * 1024);
        assert!(sent_rx.try_recv().is_err(), "tail over budget dropped");
        assert_eq!(sessions.stats().budget_dropped, 2);

        // Warning pressure halves the budget (104KiB):
        // a 2 x 100KiB batch admits one packet.
        let pressure = Arc::new(AtomicU8::new(1));
        sessions.set_pressure_source(pressure.clone());
        sessions
            .forward_batch(
                "tun-in",
                src,
                &packets[..2],
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || async { Err(msg("must reuse session")) },
            )
            .await
            .unwrap();
        assert_eq!(sent_rx.recv().await.unwrap().1.len(), 100 * 1024);
        assert!(sent_rx.try_recv().is_err());
        assert_eq!(sessions.stats().budget_dropped, 3);

        // Critical pressure zeroes the budget: even a
        // small packet drops, without creating a session
        // for a new source.
        pressure.store(2, Ordering::SeqCst);
        sessions
            .forward(
                "tun-in",
                ("10.0.0.2".parse().unwrap(), 9999),
                &dst,
                b"x",
                Duration::from_secs(30),
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                0,
                || ReplySink::Channel(reply_tx.clone()),
                || async { Err(msg("must not create under critical pressure")) },
            )
            .await
            .unwrap();
        assert_eq!(sessions.count(), 1, "no session minted at zero budget");
        assert_eq!(sessions.stats().budget_dropped, 4);
        sessions.close_all();
    }

    #[test]
    fn sent_peers_evicts_oldest_at_cap() {
        let mut peers = SentPeers::default();
        for i in 0..(SENT_PEERS_MAX + 5) {
            peers.record(&UdpAddr::new(format!("10.{}.{}.1", i / 256, i % 256), 53));
        }
        assert_eq!(peers.addrs.len(), SENT_PEERS_MAX);
        assert_eq!(peers.ips.len(), SENT_PEERS_MAX);
        assert!(peers.evicted >= 10);
        // Oldest evicted, newest retained.
        assert!(!peers.allow(
            &UdpAddr::new("10.0.0.1".to_string(), 53),
            NatBehavior::AddressAndPortDependent
        ));
        let last = SENT_PEERS_MAX + 4;
        assert!(peers.allow(
            &UdpAddr::new(format!("10.{}.{}.1", last / 256, last % 256), 53),
            NatBehavior::AddressAndPortDependent
        ));
    }

    #[tokio::test]
    async fn batch114_dial_limit_refuses_before_create_and_releases_bytes() {
        let sessions = Arc::new(UdpSessions::new());
        sessions
            .dial_inflight
            .store(UDP_DIAL_INFLIGHT_MAX, Ordering::SeqCst);
        let (tx, _rx) = mpsc::channel(1);
        let err = sessions
            .forward(
                "s",
                ("192.0.2.1".parse().unwrap(), 10000),
                &UdpAddr::new("192.0.2.2", 53),
                b"x",
                UDP_TIMEOUT,
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                16,
                || ReplySink::Channel(tx.clone()),
                || async { panic!("overload must not dial") },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("dial admission"));
        assert_eq!(sessions.stats().dial_dropped, 1);
        assert_eq!(sessions.inflight_global.load(Ordering::SeqCst), 0);
        assert_eq!(
            sessions.dial_inflight.load(Ordering::SeqCst),
            UDP_DIAL_INFLIGHT_MAX
        );
        assert!(sessions.create_locks.lock().unwrap().is_empty());
    }

    #[test]
    fn global_budget_reserved_before_dial_and_released() {
        let sessions = Arc::new(UdpSessions::new());
        let guard = sessions
            .reserve_global(UDP_GLOBAL_INGRESS_BUDGET)
            .expect("full global budget reservable pre-dial");
        assert_eq!(guard.bytes, UDP_GLOBAL_INGRESS_BUDGET);
        assert!(
            sessions.reserve_global(1).is_none(),
            "no headroom while pre-dial reservation held"
        );
        drop(guard);
        assert!(sessions.reserve_global(1).is_some(), "released on drop");
        assert_eq!(UDP_DIAL_INFLIGHT_MAX, 512);
    }
}
