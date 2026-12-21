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
//!   modes gate reply peers; LRU cap udp_nat_max, default 16384;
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
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use adapter::{NatBehavior as NatBehaviorAlias, ReplySink as ReplySinkAlias};
pub use common::UdpAddr as UdpAddrAlias;

use tokio::sync::Notify;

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

#[derive(Default)]
struct SentPeers {
    addrs: HashSet<(String, u16)>,
    ips: HashSet<IpAddr>,
    domain: bool,
}

impl SentPeers {
    fn record(&mut self, dst: &UdpAddr) {
        self.addrs.insert((dst.host.clone(), dst.port));
        match dst.ip() {
            Some(ip) => {
                self.ips.insert(ip);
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
pub struct UdpSessions {
    map: Mutex<HashMap<SessionKey, Arc<UdpSession>>>,
    /// Per-key single-flight creation locks: concurrent first
    /// packets for one key create exactly one session, while
    /// unrelated keys never serialize behind a slow dial.
    create_locks: Mutex<HashMap<SessionKey, Arc<tokio::sync::Mutex<()>>>>,
    last_class_sweep: Mutex<Option<Instant>>,
}

impl Default for UdpSessions {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpSessions {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            create_locks: Mutex::new(HashMap::new()),
            last_class_sweep: Mutex::new(None),
        }
    }

    pub fn count(&self) -> usize {
        self.map.lock().unwrap().len()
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
                (NatBehavior::EndpointIndependent, Some(ip)) => common::classify_egress(ip),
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
        let live: Vec<u32> = common::egress_prefixes(false)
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
        reply: impl FnOnce() -> ReplySink,
        create: F,
    ) -> Result<(), CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<PacketConn, CoreError>>,
    {
        let (key, session) = self
            .acquire_session(
                inbound, src, dst, timeout, mapping, filtering, nat_max, reply, create,
            )
            .await?;
        session.sent.lock().unwrap().record(dst);
        match session.conn.send_to(payload, dst).await {
            Ok(()) => {
                session.touch();
                Ok(())
            }
            Err(e) => {
                self.evict(&key, &session);
                Err(e)
            }
        }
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
        reply: impl FnOnce() -> ReplySink,
        create: F,
    ) -> Result<(), CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<PacketConn, CoreError>>,
    {
        let Some((first_dst, _)) = packets.first() else {
            return Ok(());
        };
        let (key, session) = self
            .acquire_session(
                inbound, src, first_dst, timeout, mapping, filtering, nat_max, reply, create,
            )
            .await?;
        {
            let mut sent = session.sent.lock().unwrap();
            for (dst, _) in packets {
                sent.record(dst);
            }
        }
        match session.conn.send_batch(packets).await {
            Ok(()) => {
                session.touch();
                Ok(())
            }
            Err(e) => {
                self.evict(&key, &session);
                Err(e)
            }
        }
    }

    /// A failed send means the packet conn is dead (session
    /// torn down, stream FIN): evict instead of touching, or
    /// retransmits keep a blackhole session alive forever
    /// (official packet copy ends the session on write
    /// error).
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
        reply: impl FnOnce() -> ReplySink,
        create: F,
    ) -> Result<(SessionKey, Arc<UdpSession>), CoreError>
    where
        F: FnOnce() -> Fut,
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
        let reply_sink = reply();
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
                let guard = create_lock.lock().await;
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
                        let conn = match create().await {
                            Ok(conn) => Arc::new(conn),
                            Err(e) => {
                                drop(guard);
                                self.release_create_lock(&key, &create_lock);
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
                        });
                        {
                            let mut map = self.map.lock().unwrap();
                            if let Some(old) = map.insert(key.clone(), session.clone()) {
                                old.close();
                            }
                            // LRU cap (sing-tun freelru MaxSize):
                            // evict least-recently-active sessions.
                            let max = if nat_max == 0 { 16384 } else { nat_max } as usize;
                            while map.len() > max {
                                let oldest = map
                                    .iter()
                                    .filter(|(_, s)| !Arc::ptr_eq(s, &session))
                                    .min_by_key(|(_, s)| *s.last_active.lock().unwrap())
                                    .map(|(k, s)| (k.clone(), s.clone()));
                                match oldest {
                                    Some((k, s)) => {
                                        map.remove(&k);
                                        s.close();
                                    }
                                    None => break,
                                }
                            }
                        }
                        self.spawn_reply_loop(key.clone(), session.clone());
                        session
                    }
                };
                drop(guard);
                self.release_create_lock(&key, &create_lock);
                session
            }
        };
        Ok((key, session))
    }

    /// Drop a per-key creation lock once no waiter holds it.
    /// While waiters remain the entry stays, so a new caller
    /// joins the same single-flight instead of racing it; the
    /// last waiter removes it (the session then exists, or
    /// creation failed with nobody left to retry).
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
        common::spawn_scoped(async move {
            loop {
                if session.expired() {
                    break;
                }
                let remaining = session
                    .timeout
                    .saturating_sub(session.last_active.lock().unwrap().elapsed());
                tokio::select! {
                    _ = session.close_notify.notified() => break,
                    result = tokio::time::timeout(remaining, session.conn.recv_from()) => {
                        match result {
                            Ok(Ok((source, payload))) => {
                                // Batch-drain already-queued
                                // replies (packetConnectionCopy
                                // read-waiter batch): datagram
                                // conns expose try_recv_from,
                                // stream conns return None and
                                // keep per-packet delivery.
                                let mut batch = vec![(source, payload)];
                                while batch.len() < 64 {
                                    match session.conn.try_recv_from() {
                                        Some(Ok(pair)) => batch.push(pair),
                                        _ => break,
                                    }
                                }
                                batch.retain(|(source, _)| {
                                    session.sent.lock().unwrap().allow(source, session.filtering)
                                });
                                if !batch.is_empty() {
                                    session.touch();
                                    let reply = session.reply.lock().unwrap().clone();
                                    reply.deliver_batch(&batch).await;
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
                    || ReplySink::Channel(reply_tx),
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
            let conn = conn.lock().unwrap().take().unwrap();
            || async move { Ok(conn) }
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
                    || ReplySink::Channel(reply_tx),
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
            tasks.push(common::spawn_scoped(async move {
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
                        || ReplySink::Channel(reply_tx),
                        || async {
                            created.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            let (conn, inject, sent) = channel_pair();
                            // Keep both channel ends alive: dropping
                            // inject ends the reply loop and evicts
                            // the session, dropping sent fails sends.
                            common::spawn_scoped(async move {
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
                || ReplySink::Channel(tx1),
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
                || ReplySink::Channel(tx2),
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
            common::spawn_scoped(async move {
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
                        || ReplySink::Channel(reply_tx),
                        || async move {
                            gate.notified().await;
                            let (conn, inject, mut sent) = channel_pair();
                            common::spawn_scoped(async move {
                                let _inject = inject;
                                while sent.recv().await.is_some() {}
                            });
                            Ok(conn)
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
                || ReplySink::Channel(reply_tx),
                || async {
                    let (conn, inject, mut sent) = channel_pair();
                    common::spawn_scoped(async move {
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
                || ReplySink::Channel(reply_tx),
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
}
