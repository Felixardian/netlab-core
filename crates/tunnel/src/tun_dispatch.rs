//! Flow dispatcher in front of the TUN stack (sing-tun
//! `flow.go` / `flow_dispatch.go` / `flow_nat.go` /
//! `flow_reject.go` / `flow_dns.go` semantics, written
//! independently): JudgeFlow verdicts are cached per flow,
//! forwarded flows are NAT-rewritten towards their port and
//! return packets are rewritten back, closed flows leave a
//! tombstone, and judging holds later packets of the same flow
//! instead of judging twice.
//!
//! Timeout/capacity values are the sing-tun originals
//! (`flow_dispatch.go`): TCP established idle 2h4m, transitory
//! 4m, closing 10s, UDP 5m (verdict/tun option overrides),
//! ICMP 1m, tombstone 4m, table capacity 16384, sweep every
//! 30s visiting at most 2048 entries, judging hold 512 packets
//! total / 128 per flow, selector range 49152..=65535.
//!
//! Accepted UDP is integrated here (batch 3): the dispatcher
//! owns the NAT session grouping (mapping mode + egress
//! interface class), the return path (filtering, domain
//! unmapping honoring `udp_disable_domain_unmapping`, packet
//! synthesis), ICMP-error effects on sessions, and session
//! expiry/cap; the engine packet connection remains the
//! transport. Non-echo ICMP is judged and packet-forwarded
//! through flow ports (bridge/endpoint/direct ping port);
//! accepted (proxy) non-echo ICMP is dropped counted, as no
//! proxy protocol carries ICMP upstream either. Non-unicast
//! destinations drop before judging (sing-tun dropNonUnicast),
//! except multicast UDP when `forward_multicast` is set.
//!
//! Deviations from sing-tun, stated explicitly:
//! - Fragments are reassembled before dispatch (existing TUN
//!   behavior), so the dispatcher's fragment table /
//!   fragment-at-judging path is not reproduced; a reassembled
//!   packet is judged/forwarded whole.
//! - No batch/GSO relay buffers (packet-IO batch); oversized
//!   TCP is segmented, oversized IPv4 non-DF fragmented, other
//!   oversized packets answer ICMP Packet Too Big.
//! - Inspector callbacks are not wired (no consumer yet).

use adapter::{
    FlowAction, FlowCloseReason, FlowHandle, FlowPort, FlowReturn, FlowTracker, FlowVerdict,
    NatBehavior,
};
use common::{build_icmp_echo_reply, build_icmp_info_reply, build_icmp_unreachable};
use netstack::stack::{parse_ip, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub const TCP_ESTABLISHED_TIMEOUT: Duration = Duration::from_secs(2 * 3600 + 4 * 60);
pub const TCP_TRANSITORY_TIMEOUT: Duration = Duration::from_secs(4 * 60);
pub const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub const DEFAULT_ICMP_TIMEOUT: Duration = Duration::from_secs(60);
pub const TOMBSTONE_TIMEOUT: Duration = Duration::from_secs(4 * 60);
pub const FLOW_TABLE_CAPACITY: usize = 16384;
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const SWEEP_LIMIT: usize = FLOW_TABLE_CAPACITY / 8;
const HOLD_CAPACITY: usize = 512;
const HOLD_PER_FLOW: usize = 128;
const SELECTOR_MIN: u16 = 49152;
const SELECTOR_MAX: u16 = 65535;
const EXHAUSTED_LOG_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Default, Clone, Copy)]
pub struct DispatcherStats {
    pub judged: u64,
    pub cache_hits: u64,
    pub held: u64,
    pub held_dropped: u64,
    pub accepted: u64,
    pub flow_forwarded: u64,
    pub flow_returned: u64,
    pub flow_write_errors: u64,
    pub rejected: u64,
    pub rejected_tcp: u64,
    pub rejected_udp: u64,
    pub rejected_icmp: u64,
    pub icmp_returned: u64,
    pub icmp_write_errors: u64,
    pub dropped: u64,
    pub hijacked: u64,
    pub bypass_accepted: u64,
    pub tombstone_dropped: u64,
    pub selector_exhausted: u64,
    pub expired: u64,
    pub evicted: u64,
    pub udp_accepted: u64,
    pub udp_returned: u64,
    pub udp_reply_filtered: u64,
    pub udp_unmapped: u64,
    pub udp_sessions_evicted: u64,
    pub icmp_non_echo_forwarded: u64,
    pub icmp_error_translated: u64,
    pub icmp_error_dropped: u64,
    pub non_unicast_dropped: u64,
    pub multicast_forwarded: u64,
    pub host_queue_dropped: u64,
}

#[derive(Default)]
struct StatsInner {
    judged: std::sync::atomic::AtomicU64,
    cache_hits: std::sync::atomic::AtomicU64,
    held: std::sync::atomic::AtomicU64,
    held_dropped: std::sync::atomic::AtomicU64,
    accepted: std::sync::atomic::AtomicU64,
    flow_forwarded: std::sync::atomic::AtomicU64,
    flow_returned: std::sync::atomic::AtomicU64,
    flow_write_errors: std::sync::atomic::AtomicU64,
    rejected: std::sync::atomic::AtomicU64,
    rejected_tcp: std::sync::atomic::AtomicU64,
    rejected_udp: std::sync::atomic::AtomicU64,
    rejected_icmp: std::sync::atomic::AtomicU64,
    icmp_returned: std::sync::atomic::AtomicU64,
    icmp_write_errors: std::sync::atomic::AtomicU64,
    dropped: std::sync::atomic::AtomicU64,
    hijacked: std::sync::atomic::AtomicU64,
    bypass_accepted: std::sync::atomic::AtomicU64,
    tombstone_dropped: std::sync::atomic::AtomicU64,
    selector_exhausted: std::sync::atomic::AtomicU64,
    expired: std::sync::atomic::AtomicU64,
    evicted: std::sync::atomic::AtomicU64,
    udp_accepted: std::sync::atomic::AtomicU64,
    udp_returned: std::sync::atomic::AtomicU64,
    udp_reply_filtered: std::sync::atomic::AtomicU64,
    udp_unmapped: std::sync::atomic::AtomicU64,
    udp_sessions_evicted: std::sync::atomic::AtomicU64,
    icmp_non_echo_forwarded: std::sync::atomic::AtomicU64,
    icmp_error_translated: std::sync::atomic::AtomicU64,
    icmp_error_dropped: std::sync::atomic::AtomicU64,
    non_unicast_dropped: std::sync::atomic::AtomicU64,
    multicast_forwarded: std::sync::atomic::AtomicU64,
    host_queue_dropped: std::sync::atomic::AtomicU64,
}

impl StatsInner {
    fn snapshot(&self) -> DispatcherStats {
        use std::sync::atomic::Ordering::Relaxed;
        DispatcherStats {
            judged: self.judged.load(Relaxed),
            cache_hits: self.cache_hits.load(Relaxed),
            held: self.held.load(Relaxed),
            held_dropped: self.held_dropped.load(Relaxed),
            accepted: self.accepted.load(Relaxed),
            flow_forwarded: self.flow_forwarded.load(Relaxed),
            flow_returned: self.flow_returned.load(Relaxed),
            flow_write_errors: self.flow_write_errors.load(Relaxed),
            rejected: self.rejected.load(Relaxed),
            rejected_tcp: self.rejected_tcp.load(Relaxed),
            rejected_udp: self.rejected_udp.load(Relaxed),
            rejected_icmp: self.rejected_icmp.load(Relaxed),
            icmp_returned: self.icmp_returned.load(Relaxed),
            icmp_write_errors: self.icmp_write_errors.load(Relaxed),
            dropped: self.dropped.load(Relaxed),
            hijacked: self.hijacked.load(Relaxed),
            bypass_accepted: self.bypass_accepted.load(Relaxed),
            tombstone_dropped: self.tombstone_dropped.load(Relaxed),
            selector_exhausted: self.selector_exhausted.load(Relaxed),
            expired: self.expired.load(Relaxed),
            evicted: self.evicted.load(Relaxed),
            udp_accepted: self.udp_accepted.load(Relaxed),
            udp_returned: self.udp_returned.load(Relaxed),
            udp_reply_filtered: self.udp_reply_filtered.load(Relaxed),
            udp_unmapped: self.udp_unmapped.load(Relaxed),
            udp_sessions_evicted: self.udp_sessions_evicted.load(Relaxed),
            icmp_non_echo_forwarded: self.icmp_non_echo_forwarded.load(Relaxed),
            icmp_error_translated: self.icmp_error_translated.load(Relaxed),
            icmp_error_dropped: self.icmp_error_dropped.load(Relaxed),
            non_unicast_dropped: self.non_unicast_dropped.load(Relaxed),
            multicast_forwarded: self.multicast_forwarded.load(Relaxed),
            host_queue_dropped: self.host_queue_dropped.load(Relaxed),
        }
    }
    fn bump(counter: &std::sync::atomic::AtomicU64) {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// What the stack loop must do with a packet the dispatcher did
/// not consume itself.
pub enum DispatchOutput {
    /// Into the userspace stack; `verdict` is set on the packet
    /// that installed an accept entry (TCP SYN), so the L4
    /// bridge can use the pre-match handoff.
    Stack {
        packet: Vec<u8>,
        verdict: Option<FlowVerdict>,
    },
    /// UDP packet for the DNS hijack handler.
    Dns {
        packet: Vec<u8>,
    },
    /// Accepted UDP packet for the engine packet-connection
    /// path; `session` is the dispatcher NAT session whose
    /// return path replies must use.
    Udp {
        packet: Vec<u8>,
        verdict: FlowVerdict,
        session: Option<u64>,
    },
    /// Accepted ICMP echo for the legacy icmp_echo path
    /// (only when no flow port carried it).
    Icmp {
        packet: Vec<u8>,
        verdict: FlowVerdict,
    },
    /// Synthesized reply packet back to the client.
    Reply(Vec<u8>),
    Consumed,
}

pub enum Begin {
    /// Not a flow packet: stack handles it (PMTU etc.).
    Unhandled(Vec<u8>),
    Outputs(Vec<DispatchOutput>),
    /// Caller must judge (async) and then call `finish`.
    Judge {
        key: FlowKey,
        first_packet: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ReverseKey {
    port_id: usize,
    protocol: u8,
    source: SocketAddr,
    destination: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MappingKey {
    port_id: usize,
    client: SocketAddr,
    server_addr: Option<IpAddr>,
    server_port: Option<u16>,
}

struct MappingState {
    selector: u16,
    port_addr: IpAddr,
    anchor: FlowKey,
    refs: usize,
    contacted_addrs: HashSet<IpAddr>,
    contacted: HashSet<SocketAddr>,
}

struct FlowState {
    port: Arc<dyn FlowPort>,
    port_id: usize,
    protocol: u8,
    client: SocketAddr,
    client_dst: SocketAddr,
    server: SocketAddr,
    port_addr: IpAddr,
    selector: u16,
    routed: bool,
    effective_mtu: u32,
    tracker: Option<Arc<dyn FlowTracker>>,
    established: bool,
    fin_forward: bool,
    fin_reverse: bool,
    closed: bool,
    reported: bool,
    udp_timeout: Option<Duration>,
    reverse_key: ReverseKey,
    mapping_key: Option<MappingKey>,
    last_reverse: Option<Instant>,
}

struct AcceptState {
    verdict: FlowVerdict,
    udp_session: Option<u64>,
}

/// Dispatcher-owned accepted-UDP NAT session (sing-tun
/// udp_nat.go session + route/conn.go NAT unmapping state).
struct UdpAcceptSession {
    client: SocketAddr,
    /// First packet destination (origin for unmapping).
    origin: SocketAddr,
    /// First verdict target host/port (domain or IP).
    target_host: String,
    target_port: u16,
    disable_unmapping: bool,
    contacted_addrs: HashSet<IpAddr>,
    contacted: HashSet<SocketAddr>,
    refs: usize,
    last_active: Instant,
    closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpSessionKey {
    client: SocketAddr,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    egress_class: u32,
}

enum EntryKind {
    Accept(Box<AcceptState>),
    Flow(Box<FlowState>),
    Reject(option::RejectMethod),
    Drop,
    HijackDns,
    Tombstone(Option<Box<FlowState>>),
}

struct Entry {
    kind: EntryKind,
    idle: Duration,
    deadline: Instant,
}

struct Judging {
    held: Vec<Vec<u8>>,
}

struct AttachedPort {
    port: Arc<dyn FlowPort>,
    return_path: Arc<dyn FlowReturn>,
}

struct Inner {
    entries: HashMap<FlowKey, Entry>,
    judging: HashMap<FlowKey, Judging>,
    held_total: usize,
    reverse: HashMap<ReverseKey, FlowKey>,
    mappings: HashMap<MappingKey, MappingState>,
    attached: HashMap<usize, AttachedPort>,
    udp_sessions: HashMap<UdpSessionKey, u64>,
    udp_by_id: HashMap<u64, (UdpSessionKey, Arc<Mutex<UdpAcceptSession>>)>,
    next_udp_session: u64,
    selector_counter: u32,
    last_sweep: Instant,
    exhausted_log_at: Option<Instant>,
    exhausted_pending_log: bool,
}

pub struct DispatcherConfig {
    pub mtu: u32,
    pub udp_timeout: Duration,
    pub udp_mapping: NatBehavior,
    pub udp_filtering: NatBehavior,
    pub icmp_timeout: Duration,
    /// Accepted-UDP session cap (tun udp_nat_max; 0 = 16384).
    pub udp_nat_max: u32,
    /// sing-tun StackOptions.ForwardMulticast (no sing-box
    /// config surface sets it; default false drops multicast).
    pub forward_multicast: bool,
    /// TUN subnet broadcast address (dropNonUnicast).
    pub broadcast_addr: Option<Ipv4Addr>,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            mtu: 0,
            udp_timeout: DEFAULT_UDP_TIMEOUT,
            udp_mapping: NatBehavior::EndpointIndependent,
            udp_filtering: NatBehavior::EndpointIndependent,
            icmp_timeout: DEFAULT_ICMP_TIMEOUT,
            udp_nat_max: 0,
            forward_multicast: false,
            broadcast_addr: None,
        }
    }
}

pub struct FlowDispatcher {
    config: DispatcherConfig,
    host_tx: mpsc::Sender<Vec<u8>>,
    inner: Mutex<Inner>,
    stats: StatsInner,
}

struct PortReturn {
    dispatcher: Weak<FlowDispatcher>,
    port_id: usize,
}

impl FlowReturn for PortReturn {
    fn return_packet(&self, packet: &[u8]) -> bool {
        match self.dispatcher.upgrade() {
            Some(dispatcher) => dispatcher.handle_return(self.port_id, packet),
            None => false,
        }
    }
}

struct DispatcherFlowHandle {
    dispatcher: Weak<FlowDispatcher>,
    key: FlowKey,
}

impl FlowHandle for DispatcherFlowHandle {
    fn close_flow(&self) {
        if let Some(dispatcher) = self.dispatcher.upgrade() {
            dispatcher.close_flow(self.key);
        }
    }
}

// Global selector reservations per port identity, so two TUN
// dispatchers forwarding through the same port never claim the
// same NAT selector for conflicting flows (sing-tun portNAT is
// shared per port).
#[derive(Clone, PartialEq, Eq, Hash)]
struct ReservationKey {
    port_id: usize,
    protocol: u8,
    port_addr: IpAddr,
    selector: u16,
    // TCP/ICMP selectors may be shared across different
    // servers; UDP selectors are exclusive per port address.
    server: Option<SocketAddr>,
}

fn reservations() -> &'static Mutex<HashMap<ReservationKey, usize>> {
    static RESERVATIONS: OnceLock<Mutex<HashMap<ReservationKey, usize>>> = OnceLock::new();
    RESERVATIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn port_id(port: &Arc<dyn FlowPort>) -> usize {
    Arc::as_ptr(port) as *const () as usize
}

fn claim_selector(key: &ReservationKey) -> bool {
    let mut all = reservations().lock().unwrap();
    if key.protocol == PROTO_UDP {
        let conflict = all.keys().any(|existing| {
            existing.port_id == key.port_id
                && existing.protocol == PROTO_UDP
                && existing.port_addr == key.port_addr
                && existing.selector == key.selector
        });
        if conflict {
            // Same mapping re-claim is handled by the caller
            // (refs), never by claiming twice.
            return false;
        }
    } else if all.contains_key(key) {
        return false;
    }
    *all.entry(key.clone()).or_insert(0) += 1;
    true
}

fn release_selector(key: &ReservationKey) {
    let mut all = reservations().lock().unwrap();
    if let Some(refs) = all.get_mut(key) {
        *refs = refs.saturating_sub(1);
        if *refs == 0 {
            all.remove(key);
        }
    }
}

fn reservation_key(flow: &FlowState) -> ReservationKey {
    ReservationKey {
        port_id: flow.port_id,
        protocol: flow.protocol,
        port_addr: if flow.routed {
            flow.client.ip()
        } else {
            flow.port_addr
        },
        selector: flow.selector,
        server: if flow.protocol == PROTO_UDP {
            None
        } else {
            Some(flow.server)
        },
    }
}

/// Parsed view of one packet for dispatch purposes.
#[derive(Clone, Copy)]
struct PacketInfo {
    protocol: u8,
    source: SocketAddr,
    destination: SocketAddr,
    payload_offset: usize,
    tcp_flags: u8,
    icmp_type: u8,
}

fn packet_info(packet: &[u8]) -> Option<PacketInfo> {
    let parsed = parse_ip(packet)?;
    if parsed.fragmented {
        return None;
    }
    let payload = packet.get(parsed.payload_offset..)?;
    let (src_port, dst_port, tcp_flags, icmp_type) = match parsed.protocol {
        PROTO_TCP if payload.len() >= 20 => (
            u16::from_be_bytes([payload[0], payload[1]]),
            u16::from_be_bytes([payload[2], payload[3]]),
            payload[13],
            0,
        ),
        PROTO_UDP if payload.len() >= 8 => (
            u16::from_be_bytes([payload[0], payload[1]]),
            u16::from_be_bytes([payload[2], payload[3]]),
            0,
            0,
        ),
        // ICMP identifier is the selector on both sides
        // (sing-tun flow_nat.go) for echo and the other
        // identifier-carrying informational types; the rest
        // key by type/code so distinct non-echo flows do not
        // collide on a zero identifier.
        PROTO_ICMPV4 | PROTO_ICMPV6 if payload.len() >= 8 => {
            let selector = if icmp_has_identifier(parsed.protocol, payload[0]) {
                u16::from_be_bytes([payload[4], payload[5]])
            } else {
                ((payload[0] as u16) << 8) | payload[1] as u16
            };
            (selector, selector, 0, payload[0])
        }
        _ => return None,
    };
    Some(PacketInfo {
        protocol: parsed.protocol,
        source: SocketAddr::new(parsed.src, src_port),
        destination: SocketAddr::new(parsed.dst, dst_port),
        payload_offset: parsed.payload_offset,
        tcp_flags,
        icmp_type,
    })
}

fn is_icmp(protocol: u8) -> bool {
    protocol == PROTO_ICMPV4 || protocol == PROTO_ICMPV6
}

fn icmp_has_identifier(protocol: u8, icmp_type: u8) -> bool {
    match protocol {
        // echo, timestamp, information, address mask.
        PROTO_ICMPV4 => matches!(icmp_type, 0 | 8 | 13 | 14 | 15 | 16 | 17 | 18),
        // echo only; ND/MLD carry no identifier.
        _ => matches!(icmp_type, 128 | 129),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IcmpKind {
    Echo,
    EchoReply,
    Error,
    /// Informational non-echo (timestamp, traceroute, ...):
    /// judged and packet-forwarded through flow ports.
    Info,
    /// Link-local control (ND/MLD/router discovery): never
    /// forwarded, dropped counted.
    LocalLink,
}

fn icmp_kind(protocol: u8, icmp_type: u8) -> IcmpKind {
    match protocol {
        PROTO_ICMPV4 => match icmp_type {
            8 => IcmpKind::Echo,
            0 => IcmpKind::EchoReply,
            3 | 4 | 5 | 11 | 12 => IcmpKind::Error,
            9 | 10 => IcmpKind::LocalLink,
            _ => IcmpKind::Info,
        },
        _ => match icmp_type {
            128 => IcmpKind::Echo,
            129 => IcmpKind::EchoReply,
            1..=4 => IcmpKind::Error,
            130 | 131 | 132 | 133 | 134 | 135 | 136 | 137 | 143 => IcmpKind::LocalLink,
            _ => IcmpKind::Info,
        },
    }
}

/// Embedded packet of an ICMP error (header + 8 bytes quote
/// may truncate the transport header; selectors still parse).
fn embedded_info(packet: &[u8]) -> Option<(PacketInfo, usize)> {
    let parsed = parse_ip(packet)?;
    if icmp_kind(parsed.protocol, *packet.get(parsed.payload_offset)?) != IcmpKind::Error {
        return None;
    }
    let offset = parsed.payload_offset + 8;
    let embedded = packet.get(offset..)?;
    let info = packet_info(embedded).or_else(|| {
        let inner = parse_ip(embedded)?;
        let payload = embedded.get(inner.payload_offset..)?;
        let (src_port, dst_port) = match inner.protocol {
            PROTO_TCP | PROTO_UDP if payload.len() >= 4 => (
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
            ),
            PROTO_ICMPV4 | PROTO_ICMPV6 if payload.len() >= 6 => {
                (u16::from_be_bytes([payload[4], payload[5]]), 0)
            }
            _ => return None,
        };
        Some(PacketInfo {
            protocol: inner.protocol,
            source: SocketAddr::new(inner.src, src_port),
            destination: SocketAddr::new(inner.dst, dst_port),
            payload_offset: inner.payload_offset,
            tcp_flags: 0,
            icmp_type: 0,
        })
    })?;
    Some((info, offset))
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn fix_checksums(packet: &mut [u8], info: &PacketInfo, preserve_zero_udp: bool) {
    let src = info.source.ip();
    let dst = info.destination.ip();
    // Re-read addresses from the packet: callers patch them
    // before calling.
    let (src, dst) = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => (
            IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
        ),
        Some(6) if packet.len() >= 40 => {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&packet[8..24]);
            d.copy_from_slice(&packet[24..40]);
            (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)))
        }
        _ => (src, dst),
    };
    if packet.first().map(|b| b >> 4) == Some(4) {
        let ihl = (packet[0] & 0x0f) as usize * 4;
        if ihl >= 20 && packet.len() >= ihl {
            packet[10..12].copy_from_slice(&[0, 0]);
            let sum = checksum(&packet[..ihl]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        }
    }
    let offset = info.payload_offset;
    if packet.len() <= offset {
        return;
    }
    let segment_len = packet.len() - offset;
    let checksum_offset = match info.protocol {
        PROTO_TCP => offset + 16,
        PROTO_UDP => offset + 6,
        PROTO_ICMPV4 | PROTO_ICMPV6 => offset + 2,
        _ => return,
    };
    if packet.len() < checksum_offset + 2 {
        return;
    }
    if info.protocol == PROTO_UDP && preserve_zero_udp {
        packet[checksum_offset..checksum_offset + 2].copy_from_slice(&[0, 0]);
        return;
    }
    packet[checksum_offset..checksum_offset + 2].copy_from_slice(&[0, 0]);
    let mut pseudo = Vec::with_capacity(40 + segment_len);
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            if info.protocol != PROTO_ICMPV4 {
                pseudo.extend_from_slice(&s.octets());
                pseudo.extend_from_slice(&d.octets());
                pseudo.extend_from_slice(&[0, info.protocol]);
                pseudo.extend_from_slice(&(segment_len as u16).to_be_bytes());
            }
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(segment_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, info.protocol]);
        }
        _ => return,
    }
    pseudo.extend_from_slice(&packet[offset..]);
    let mut sum = checksum(&pseudo);
    if info.protocol == PROTO_UDP && sum == 0 {
        sum = 0xffff;
    }
    packet[checksum_offset..checksum_offset + 2].copy_from_slice(&sum.to_be_bytes());
}

fn patch_address(packet: &mut [u8], source: bool, addr: IpAddr) {
    match (packet.first().map(|b| b >> 4), addr) {
        (Some(4), IpAddr::V4(v4)) => {
            let offset = if source { 12 } else { 16 };
            packet[offset..offset + 4].copy_from_slice(&v4.octets());
        }
        (Some(6), IpAddr::V6(v6)) => {
            let offset = if source { 8 } else { 24 };
            packet[offset..offset + 16].copy_from_slice(&v6.octets());
        }
        _ => {}
    }
}

fn patch_selector(packet: &mut [u8], info: &PacketInfo, source: bool, selector: u16) {
    let offset = match info.protocol {
        PROTO_TCP | PROTO_UDP => info.payload_offset + if source { 0 } else { 2 },
        PROTO_ICMPV4 | PROTO_ICMPV6 if source => info.payload_offset + 4,
        _ => return,
    };
    if packet.len() >= offset + 2 {
        packet[offset..offset + 2].copy_from_slice(&selector.to_be_bytes());
    }
}

/// Clamp the TCP MSS option on SYN packets (only ever lowers).
fn clamp_mss(packet: &mut [u8], info: &PacketInfo, mtu: u32) {
    if info.protocol != PROTO_TCP || info.tcp_flags & 0x02 == 0 || mtu == 0 {
        return;
    }
    let header_size = if info.source.is_ipv6() { 60 } else { 40 };
    if mtu <= header_size {
        return;
    }
    let clamp = (mtu - header_size) as u16;
    let offset = info.payload_offset;
    if packet.len() < offset + 20 {
        return;
    }
    let data_offset = (packet[offset + 12] >> 4) as usize * 4;
    if data_offset < 20 || packet.len() < offset + data_offset {
        return;
    }
    let mut pos = offset + 20;
    let end = offset + data_offset;
    while pos < end {
        match packet[pos] {
            0 => break,
            1 => pos += 1,
            kind => {
                if pos + 1 >= end {
                    break;
                }
                let len = packet[pos + 1] as usize;
                if len < 2 || pos + len > end {
                    break;
                }
                if kind == 2 && len == 4 {
                    let mss = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
                    if mss > clamp {
                        packet[pos + 2..pos + 4].copy_from_slice(&clamp.to_be_bytes());
                    }
                }
                pos += len;
            }
        }
    }
}

/// Rewrite one packet per the flow's forward/reverse rule.
#[allow(clippy::too_many_arguments)]
fn rewrite_packet(
    packet: &[u8],
    info: &PacketInfo,
    src_addr: Option<IpAddr>,
    src_selector: Option<u16>,
    dst_addr: Option<IpAddr>,
    dst_selector: Option<u16>,
    mtu: u32,
) -> Vec<u8> {
    let mut out = packet.to_vec();
    let preserve_zero_udp = info.protocol == PROTO_UDP
        && info.source.is_ipv4()
        && packet
            .get(info.payload_offset + 6..info.payload_offset + 8)
            .is_some_and(|bytes| bytes == [0, 0]);
    if let Some(addr) = src_addr {
        patch_address(&mut out, true, addr);
    }
    if let Some(addr) = dst_addr {
        patch_address(&mut out, false, addr);
    }
    if let Some(selector) = src_selector {
        patch_selector(&mut out, info, true, selector);
    }
    if let Some(selector) = dst_selector {
        patch_selector(&mut out, info, false, selector);
    }
    clamp_mss(&mut out, info, mtu);
    fix_checksums(&mut out, info, preserve_zero_udp);
    out
}

enum Relay {
    Packets(Vec<Vec<u8>>),
    /// ICMP Packet Too Big / Fragmentation Needed to send back
    /// towards the original sender.
    TooBig(Vec<u8>),
    Drop,
}

fn build_packet_too_big(packet: &[u8], info: &PacketInfo, mtu: u32) -> Vec<u8> {
    // Quote the original IP header + 8 bytes of payload.
    let quote_len = (info.payload_offset + 8).min(packet.len());
    let quote = &packet[..quote_len];
    match (info.destination.ip(), info.source.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = 20 + 8 + quote.len();
            let mut out = vec![0x45, 0];
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0, 64, PROTO_ICMPV4, 0, 0]);
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
            let sum = checksum(&out);
            out[10..12].copy_from_slice(&sum.to_be_bytes());
            out.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
            out.extend_from_slice(&(mtu as u16).to_be_bytes());
            out.extend_from_slice(quote);
            let icmp_sum = checksum(&out[20..]);
            out[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
            out
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let payload_len = 8 + quote.len();
            let mut out = vec![0x60, 0, 0, 0];
            out.extend_from_slice(&(payload_len as u16).to_be_bytes());
            out.extend_from_slice(&[PROTO_ICMPV6, 64]);
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
            out.extend_from_slice(&[2, 0, 0, 0]);
            out.extend_from_slice(&mtu.to_be_bytes());
            out.extend_from_slice(quote);
            let info6 = PacketInfo {
                protocol: PROTO_ICMPV6,
                source: SocketAddr::new(IpAddr::V6(src), 0),
                destination: SocketAddr::new(IpAddr::V6(dst), 0),
                payload_offset: 40,
                tcp_flags: 0,
                icmp_type: 2,
            };
            fix_checksums(&mut out, &info6, false);
            out
        }
        _ => Vec::new(),
    }
}

/// Split an oversized packet for an MTU-limited port/host:
/// TCP segmentation, IPv4 fragmentation (non-DF), else PTB.
fn relay_packets(packet: Vec<u8>, info: &PacketInfo, mtu: u32) -> Relay {
    if mtu == 0 || packet.len() <= mtu as usize {
        return Relay::Packets(vec![packet]);
    }
    let mtu = mtu as usize;
    if info.protocol == PROTO_TCP {
        let offset = info.payload_offset;
        if packet.len() < offset + 20 {
            return Relay::Drop;
        }
        let data_offset = (packet[offset + 12] >> 4) as usize * 4;
        let header_len = offset + data_offset;
        if header_len >= mtu || packet.len() <= header_len {
            let ptb = build_packet_too_big(&packet, info, mtu as u32);
            return if ptb.is_empty() {
                Relay::Drop
            } else {
                Relay::TooBig(ptb)
            };
        }
        let payload = packet[header_len..].to_vec();
        let chunk = mtu - header_len;
        let base_seq = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let mut out = Vec::new();
        let mut sent = 0usize;
        while sent < payload.len() {
            let end = (sent + chunk).min(payload.len());
            let last = end == payload.len();
            let mut segment = packet[..header_len].to_vec();
            segment.extend_from_slice(&payload[sent..end]);
            // Length fields.
            match packet.first().map(|b| b >> 4) {
                Some(4) => {
                    let total = segment.len() as u16;
                    segment[2..4].copy_from_slice(&total.to_be_bytes());
                }
                Some(6) => {
                    let payload_len = (segment.len() - 40) as u16;
                    segment[4..6].copy_from_slice(&payload_len.to_be_bytes());
                }
                _ => return Relay::Drop,
            }
            let seq = base_seq.wrapping_add(sent as u32);
            segment[offset + 4..offset + 8].copy_from_slice(&seq.to_be_bytes());
            if !last {
                // FIN/PSH only on the final segment.
                segment[offset + 13] &= !(0x01 | 0x08);
            }
            fix_checksums(&mut segment, info, false);
            out.push(segment);
            sent = end;
        }
        return Relay::Packets(out);
    }
    // IPv4 fragmentation when DF is clear.
    if packet.first().map(|b| b >> 4) == Some(4) && packet.len() >= 20 {
        let field = u16::from_be_bytes([packet[6], packet[7]]);
        if field & 0x4000 == 0 {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl >= 20 && mtu > ihl + 8 {
                let payload = &packet[ihl..];
                let chunk = (mtu - ihl) / 8 * 8;
                let mut out = Vec::new();
                let mut sent = 0usize;
                while sent < payload.len() {
                    let end = (sent + chunk).min(payload.len());
                    let more = end < payload.len();
                    let mut fragment = packet[..ihl].to_vec();
                    fragment.extend_from_slice(&payload[sent..end]);
                    let total = fragment.len() as u16;
                    fragment[2..4].copy_from_slice(&total.to_be_bytes());
                    let frag_field = ((more as u16) << 13) | ((sent / 8) as u16);
                    fragment[6..8].copy_from_slice(&frag_field.to_be_bytes());
                    fragment[10..12].copy_from_slice(&[0, 0]);
                    let sum = checksum(&fragment[..ihl]);
                    fragment[10..12].copy_from_slice(&sum.to_be_bytes());
                    out.push(fragment);
                    sent = end;
                }
                return Relay::Packets(out);
            }
        }
    }
    let ptb = build_packet_too_big(&packet, info, mtu as u32);
    if ptb.is_empty() {
        Relay::Drop
    } else {
        Relay::TooBig(ptb)
    }
}

impl FlowDispatcher {
    pub fn new(config: DispatcherConfig, host_tx: mpsc::Sender<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            config,
            host_tx,
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                judging: HashMap::new(),
                held_total: 0,
                reverse: HashMap::new(),
                mappings: HashMap::new(),
                attached: HashMap::new(),
                udp_sessions: HashMap::new(),
                udp_by_id: HashMap::new(),
                next_udp_session: 1,
                selector_counter: 0,
                last_sweep: Instant::now(),
                exhausted_log_at: None,
                exhausted_pending_log: false,
            }),
            stats: StatsInner::default(),
        })
    }

    pub fn stats(&self) -> DispatcherStats {
        self.stats.snapshot()
    }

    fn idle_timeout(&self, protocol: u8, established: bool) -> Duration {
        match protocol {
            PROTO_TCP => {
                if established {
                    TCP_ESTABLISHED_TIMEOUT
                } else {
                    TCP_TRANSITORY_TIMEOUT
                }
            }
            PROTO_UDP => self.config.udp_timeout,
            _ => self.config.icmp_timeout,
        }
    }

    fn flow_idle(&self, flow: &FlowState) -> Duration {
        if flow.protocol == PROTO_TCP && flow.fin_forward && flow.fin_reverse {
            return TCP_CLOSING_TIMEOUT;
        }
        if flow.protocol == PROTO_UDP {
            if let Some(timeout) = flow.udp_timeout.filter(|t| !t.is_zero()) {
                // B-T5: route/protocol packet timeout capped
                // by the TUN inbound udp_timeout.
                return timeout.min(self.config.udp_timeout);
            }
        }
        let established = flow.established && !flow.fin_forward && !flow.fin_reverse;
        self.idle_timeout(flow.protocol, established)
    }

    /// Entry point for one validated, reassembled packet from
    /// the client side. Non-flow packets (other protocols,
    /// non-echo ICMP) return `Unhandled` for the stack path.
    pub fn begin(self: &Arc<Self>, packet: Vec<u8>) -> Begin {
        let Some(info) = packet_info(&packet) else {
            return Begin::Unhandled(packet);
        };
        // Non-unicast destinations drop before judging
        // (sing-tun dropNonUnicast), except multicast UDP
        // under ForwardMulticast. Deviation: loopback
        // destinations are judged (packet-channel hosts and
        // the bench harness address local services through
        // the tun; on a real device loopback traffic never
        // enters the tun, so this is unobservable there).
        let dst_ip = info.destination.ip();
        let multicast_udp =
            self.config.forward_multicast && info.protocol == PROTO_UDP && dst_ip.is_multicast();
        if multicast_udp {
            StatsInner::bump(&self.stats.multicast_forwarded);
        } else if (!platform::is_global_unicast(dst_ip) && !dst_ip.is_loopback())
            || self
                .config
                .broadcast_addr
                .is_some_and(|broadcast| dst_ip == IpAddr::V4(broadcast))
        {
            StatsInner::bump(&self.stats.non_unicast_dropped);
            return Begin::Outputs(vec![DispatchOutput::Consumed]);
        }
        if is_icmp(info.protocol) {
            match icmp_kind(info.protocol, info.icmp_type) {
                IcmpKind::Echo | IcmpKind::Info => {}
                IcmpKind::EchoReply | IcmpKind::LocalLink => {
                    // Unsolicited echo replies and link-local
                    // control (ND/MLD/router discovery) are
                    // never forwarded.
                    StatsInner::bump(&self.stats.icmp_error_dropped);
                    return Begin::Outputs(vec![DispatchOutput::Consumed]);
                }
                IcmpKind::Error => {
                    if let Some(outputs) = self.handle_ingress_icmp_error(&packet) {
                        return Begin::Outputs(outputs);
                    }
                    // Not for a dispatcher flow/session: the
                    // stack owns it (PMTU for accepted TCP).
                    return Begin::Unhandled(packet);
                }
            }
        }
        let key = FlowKey {
            protocol: info.protocol,
            source: info.source,
            destination: info.destination,
        };
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        if let Some(entry) = inner.entries.get(&key) {
            if self.entry_expired(&inner, entry, now) {
                self.remove_entry(&mut inner, key, FlowCloseReason::Timeout);
            } else {
                StatsInner::bump(&self.stats.cache_hits);
                return Begin::Outputs(self.handle_hit(&mut inner, key, &info, packet, now));
            }
        }
        if inner.judging.contains_key(&key) {
            let held_len = inner.judging[&key].held.len();
            if held_len < HOLD_PER_FLOW && inner.held_total < HOLD_CAPACITY {
                inner.judging.get_mut(&key).unwrap().held.push(packet);
                inner.held_total += 1;
                StatsInner::bump(&self.stats.held);
            } else {
                StatsInner::bump(&self.stats.held_dropped);
            }
            return Begin::Outputs(vec![DispatchOutput::Consumed]);
        }
        // New TCP flow must start with a pure SYN; anything
        // else is unhandled so the stack can reset it.
        if info.protocol == PROTO_TCP && (info.tcp_flags & 0x02 == 0 || info.tcp_flags & 0x10 != 0)
        {
            return Begin::Outputs(vec![DispatchOutput::Stack {
                packet,
                verdict: None,
            }]);
        }
        if inner.held_total >= HOLD_CAPACITY {
            StatsInner::bump(&self.stats.held_dropped);
            return Begin::Outputs(vec![DispatchOutput::Consumed]);
        }
        inner.judging.insert(
            key,
            Judging {
                held: vec![packet.clone()],
            },
        );
        inner.held_total += 1;
        StatsInner::bump(&self.stats.judged);
        Begin::Judge {
            key,
            first_packet: packet,
        }
    }

    /// Install the verdict for a judged flow and process the
    /// held packets in order.
    pub fn finish(self: &Arc<Self>, key: FlowKey, verdict: FlowVerdict) -> Vec<DispatchOutput> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        let Some(judging) = inner.judging.remove(&key) else {
            return Vec::new();
        };
        inner.held_total = inner.held_total.saturating_sub(judging.held.len());
        let mut outputs = Vec::new();
        let mut verdict = Some(verdict);
        for packet in judging.held {
            let Some(info) = packet_info(&packet) else {
                continue;
            };
            if let Some(entry) = inner.entries.get(&key) {
                if self.entry_expired(&inner, entry, now) {
                    self.remove_entry(&mut inner, key, FlowCloseReason::Timeout);
                } else {
                    outputs.extend(self.handle_hit(&mut inner, key, &info, packet, now));
                    continue;
                }
            }
            let verdict = verdict.take().unwrap_or_else(FlowVerdict::accept);
            outputs.extend(self.install(&mut inner, key, &info, packet, verdict, now));
        }
        outputs
    }

    fn entry_expired(&self, inner: &Inner, entry: &Entry, now: Instant) -> bool {
        if let EntryKind::Flow(flow) = &entry.kind {
            if flow.closed {
                return true;
            }
        }
        if now <= entry.deadline {
            return false;
        }
        // Reverse activity extends a forwarded flow even when
        // the forward side has been idle past the deadline.
        if let EntryKind::Flow(flow) = &entry.kind {
            if let Some(last_reverse) = flow.last_reverse {
                if now <= last_reverse + entry.idle {
                    return false;
                }
            }
        }
        // Accepted-UDP reply activity extends the entry.
        if let EntryKind::Accept(state) = &entry.kind {
            if let Some(id) = state.udp_session {
                if let Some((_, session)) = inner.udp_by_id.get(&id) {
                    let session = session.lock().unwrap();
                    if !session.closed && now <= session.last_active + entry.idle {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn insert_entry(&self, inner: &mut Inner, key: FlowKey, entry: Entry, now: Instant) {
        if inner.entries.len() >= FLOW_TABLE_CAPACITY && !inner.entries.contains_key(&key) {
            self.evict_entries(inner, now);
        }
        if let Some(old) = inner.entries.insert(key, entry) {
            if let EntryKind::Accept(state) = old.kind {
                if let Some(id) = state.udp_session {
                    self.detach_udp_session(inner, id);
                }
            }
        }
    }

    fn evict_entries(&self, inner: &mut Inner, now: Instant) {
        let mut freed = false;
        let mut oldest: Option<(FlowKey, Instant)> = None;
        let keys: Vec<FlowKey> = inner.entries.keys().take(SWEEP_LIMIT).copied().collect();
        for key in keys {
            let Some(entry) = inner.entries.get(&key) else {
                continue;
            };
            if self.entry_expired(inner, entry, now) {
                self.remove_entry(inner, key, FlowCloseReason::Timeout);
                freed = true;
            } else if oldest.is_none_or(|(_, deadline)| entry.deadline < deadline) {
                oldest = Some((key, entry.deadline));
            }
        }
        if !freed {
            if let Some((key, _)) = oldest {
                self.remove_entry(inner, key, FlowCloseReason::Reset);
                StatsInner::bump(&self.stats.evicted);
            }
        }
    }

    fn remove_entry(&self, inner: &mut Inner, key: FlowKey, reason: FlowCloseReason) {
        let Some(entry) = inner.entries.remove(&key) else {
            return;
        };
        let flow = match entry.kind {
            EntryKind::Flow(flow) => Some(flow),
            EntryKind::Tombstone(flow) => flow,
            EntryKind::Accept(state) => {
                if let Some(id) = state.udp_session {
                    self.detach_udp_session(inner, id);
                }
                None
            }
            _ => None,
        };
        if let Some(mut flow) = flow {
            let reason =
                if reason == FlowCloseReason::Timeout && flow.fin_forward && flow.fin_reverse {
                    FlowCloseReason::Finished
                } else {
                    reason
                };
            self.report_close(&mut flow, reason);
            inner.reverse.remove(&flow.reverse_key);
            if let Some(mapping_key) = &flow.mapping_key {
                let remove_mapping = match inner.mappings.get_mut(mapping_key) {
                    Some(mapping) => {
                        mapping.refs = mapping.refs.saturating_sub(1);
                        mapping.refs == 0
                    }
                    None => false,
                };
                if remove_mapping {
                    inner.mappings.remove(mapping_key);
                    release_selector(&reservation_key(&flow));
                }
            } else {
                release_selector(&reservation_key(&flow));
            }
        }
    }

    fn report_close(&self, flow: &mut FlowState, reason: FlowCloseReason) {
        if !flow.reported {
            flow.reported = true;
            flow.closed = true;
            if let Some(tracker) = &flow.tracker {
                tracker.close_flow(reason);
            }
        }
    }

    fn tombstone(&self, inner: &mut Inner, key: FlowKey, now: Instant) {
        if let Some(entry) = inner.entries.get_mut(&key) {
            let kind = std::mem::replace(&mut entry.kind, EntryKind::Drop);
            entry.kind = match kind {
                EntryKind::Flow(flow) => EntryKind::Tombstone(Some(flow)),
                EntryKind::Tombstone(flow) => EntryKind::Tombstone(flow),
                EntryKind::Accept(state) => {
                    if let Some(id) = state.udp_session {
                        // detach after releasing the entry borrow
                        // is impossible here; refs are decremented
                        // inline via the session table.
                        let remove = match inner.udp_by_id.get(&id) {
                            Some((_, session)) => {
                                let mut session = session.lock().unwrap();
                                session.refs = session.refs.saturating_sub(1);
                                if session.refs == 0 {
                                    session.closed = true;
                                    true
                                } else {
                                    false
                                }
                            }
                            None => false,
                        };
                        if remove {
                            if let Some((key, _)) = inner.udp_by_id.remove(&id) {
                                inner.udp_sessions.remove(&key);
                            }
                        }
                    }
                    EntryKind::Tombstone(None)
                }
                _ => EntryKind::Tombstone(None),
            };
            entry.idle = TOMBSTONE_TIMEOUT;
            entry.deadline = now + TOMBSTONE_TIMEOUT;
        }
    }

    /// Close a flow from connection management (tracker
    /// handle): tracker reports reset, entry tombstones.
    pub fn close_flow(&self, key: FlowKey) {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        let is_flow = matches!(
            inner.entries.get(&key).map(|entry| &entry.kind),
            Some(EntryKind::Flow(_))
        );
        if is_flow {
            if let Some(entry) = inner.entries.get_mut(&key) {
                if let EntryKind::Flow(flow) = &mut entry.kind {
                    self.report_close(flow, FlowCloseReason::Reset);
                }
            }
            self.tombstone(&mut inner, key, now);
        } else if matches!(
            inner.entries.get(&key).map(|entry| &entry.kind),
            Some(EntryKind::Accept(state)) if state.udp_session.is_some()
        ) {
            self.tombstone(&mut inner, key, now);
        } else {
            self.remove_entry(&mut inner, key, FlowCloseReason::Reset);
        }
    }

    fn handle_hit(
        &self,
        inner: &mut Inner,
        key: FlowKey,
        info: &PacketInfo,
        packet: Vec<u8>,
        now: Instant,
    ) -> Vec<DispatchOutput> {
        // Take the entry out to satisfy the borrow checker;
        // it goes back unless removed/tombstoned in place.
        let Some(mut entry) = inner.entries.remove(&key) else {
            return vec![DispatchOutput::Consumed];
        };
        match &mut entry.kind {
            EntryKind::Flow(flow) => {
                if flow.closed {
                    entry.kind = EntryKind::Tombstone(match entry.kind {
                        EntryKind::Flow(flow) => Some(flow),
                        _ => unreachable!(),
                    });
                    entry.idle = TOMBSTONE_TIMEOUT;
                    entry.deadline = now + TOMBSTONE_TIMEOUT;
                    inner.entries.insert(key, entry);
                    StatsInner::bump(&self.stats.tombstone_dropped);
                    return vec![DispatchOutput::Consumed];
                }
                let mut finished = false;
                if info.protocol == PROTO_TCP {
                    if info.tcp_flags & 0x04 != 0 {
                        // RST: forward, close, tombstone.
                        let outputs = self.forward_to_port(flow, info, &packet);
                        self.report_close(flow, FlowCloseReason::Reset);
                        entry.kind = EntryKind::Tombstone(match entry.kind {
                            EntryKind::Flow(flow) => Some(flow),
                            _ => unreachable!(),
                        });
                        entry.idle = TOMBSTONE_TIMEOUT;
                        entry.deadline = now + TOMBSTONE_TIMEOUT;
                        inner.entries.insert(key, entry);
                        return outputs;
                    }
                    if info.tcp_flags & 0x01 != 0 {
                        flow.fin_forward = true;
                    } else if flow.fin_forward && flow.fin_reverse {
                        finished = true;
                    }
                }
                entry.idle = self.flow_idle(flow);
                entry.deadline = now + entry.idle;
                let outputs = self.forward_to_port(flow, info, &packet);
                if finished {
                    self.report_close(flow, FlowCloseReason::Finished);
                }
                inner.entries.insert(key, entry);
                outputs
            }
            EntryKind::Accept(state) => {
                if info.protocol == PROTO_TCP && info.tcp_flags & 0x02 == 0 {
                    // Established/stray TCP: stack owns it now,
                    // the accept entry is done (sing-tun
                    // handleHit ActionAccept).
                    return vec![DispatchOutput::Stack {
                        packet,
                        verdict: None,
                    }];
                }
                entry.deadline = now + entry.idle;
                if is_icmp(info.protocol)
                    && icmp_kind(info.protocol, info.icmp_type) == IcmpKind::Info
                {
                    // Local-stack informational requests are
                    // answered locally (timestamp/information).
                    let reply = if state.verdict.local_stack {
                        build_icmp_info_reply(&packet)
                    } else {
                        Vec::new()
                    };
                    inner.entries.insert(key, entry);
                    if reply.is_empty() {
                        StatsInner::bump(&self.stats.icmp_error_dropped);
                        return vec![DispatchOutput::Consumed];
                    }
                    return vec![DispatchOutput::Reply(reply)];
                }
                let verdict = state.verdict.clone();
                // Session may have been evicted/closed by an
                // ICMP error: recreate on this packet.
                let mut session = state.udp_session;
                if info.protocol == PROTO_UDP {
                    let alive = session.is_some_and(|id| {
                        inner
                            .udp_by_id
                            .get(&id)
                            .is_some_and(|(_, s)| !s.lock().unwrap().closed)
                    });
                    if !alive {
                        session = Some(self.attach_udp_session(inner, info, &verdict, now));
                        state.udp_session = session;
                    } else if let Some(id) = session {
                        self.touch_udp_session(inner, id, info, now);
                    }
                }
                inner.entries.insert(key, entry);
                vec![self.accept_output(info, packet, verdict, session)]
            }
            EntryKind::Reject(method) => {
                let method = *method;
                entry.deadline = now + entry.idle;
                inner.entries.insert(key, entry);
                vec![self.reject_output(info, &packet, method)]
            }
            EntryKind::Drop => {
                entry.deadline = now + entry.idle;
                inner.entries.insert(key, entry);
                StatsInner::bump(&self.stats.dropped);
                vec![DispatchOutput::Consumed]
            }
            EntryKind::HijackDns => {
                entry.deadline = now + entry.idle;
                inner.entries.insert(key, entry);
                StatsInner::bump(&self.stats.hijacked);
                vec![DispatchOutput::Dns { packet }]
            }
            EntryKind::Tombstone(_) => {
                entry.deadline = now + entry.idle;
                inner.entries.insert(key, entry);
                StatsInner::bump(&self.stats.tombstone_dropped);
                vec![DispatchOutput::Consumed]
            }
        }
    }

    fn accept_output(
        &self,
        info: &PacketInfo,
        packet: Vec<u8>,
        verdict: FlowVerdict,
        session: Option<u64>,
    ) -> DispatchOutput {
        match info.protocol {
            PROTO_UDP => DispatchOutput::Udp {
                packet,
                verdict,
                session,
            },
            PROTO_ICMPV4 | PROTO_ICMPV6 => {
                if verdict.local_stack {
                    DispatchOutput::Stack {
                        packet,
                        verdict: None,
                    }
                } else {
                    DispatchOutput::Icmp { packet, verdict }
                }
            }
            _ => DispatchOutput::Stack {
                packet,
                verdict: Some(verdict),
            },
        }
    }

    fn reject_output(
        &self,
        info: &PacketInfo,
        packet: &[u8],
        method: option::RejectMethod,
    ) -> DispatchOutput {
        // Preserve existing TUN reject semantics: TCP
        // default/reply leaves the SYN to the stack (RST),
        // drop discards; UDP default answers port-unreachable;
        // ICMP default host-unreachable, reply echo-reply.
        StatsInner::bump(&self.stats.rejected);
        match info.protocol {
            PROTO_TCP => StatsInner::bump(&self.stats.rejected_tcp),
            PROTO_UDP => StatsInner::bump(&self.stats.rejected_udp),
            _ => StatsInner::bump(&self.stats.rejected_icmp),
        }
        match info.protocol {
            PROTO_TCP => {
                if method == option::RejectMethod::Drop {
                    DispatchOutput::Consumed
                } else {
                    DispatchOutput::Stack {
                        packet: packet.to_vec(),
                        verdict: None,
                    }
                }
            }
            PROTO_UDP => {
                if method == option::RejectMethod::Drop {
                    DispatchOutput::Consumed
                } else {
                    let reply = build_icmp_unreachable(packet, true);
                    if reply.is_empty() {
                        DispatchOutput::Consumed
                    } else {
                        DispatchOutput::Reply(reply)
                    }
                }
            }
            _ => {
                let reply = match method {
                    option::RejectMethod::Default => build_icmp_unreachable(packet, false),
                    option::RejectMethod::Drop => Vec::new(),
                    option::RejectMethod::Reply => build_icmp_echo_reply(packet),
                };
                if reply.is_empty() {
                    DispatchOutput::Consumed
                } else {
                    DispatchOutput::Reply(reply)
                }
            }
        }
    }

    fn udp_session_key(&self, info: &PacketInfo) -> UdpSessionKey {
        UdpSessionKey {
            client: info.source,
            dst_ip: match self.config.udp_mapping {
                NatBehavior::EndpointIndependent => None,
                _ => Some(info.destination.ip()),
            },
            dst_port: match self.config.udp_mapping {
                NatBehavior::AddressAndPortDependent => Some(info.destination.port()),
                _ => None,
            },
            egress_class: match self.config.udp_mapping {
                NatBehavior::EndpointIndependent => {
                    platform::classify_egress(info.destination.ip())
                }
                _ => 0,
            },
        }
    }

    /// Create or reuse the dispatcher NAT session for an
    /// accepted UDP flow; records the contacted peer for
    /// filtering. Returns the session id.
    fn attach_udp_session(
        &self,
        inner: &mut Inner,
        info: &PacketInfo,
        verdict: &FlowVerdict,
        now: Instant,
    ) -> u64 {
        let key = self.udp_session_key(info);
        if let Some(&id) = inner.udp_sessions.get(&key) {
            if let Some((_, session)) = inner.udp_by_id.get(&id) {
                let mut session = session.lock().unwrap();
                if !session.closed {
                    session.refs += 1;
                    session.last_active = now;
                    session.contacted_addrs.insert(info.destination.ip());
                    session.contacted.insert(info.destination);
                    return id;
                }
            }
            inner.udp_sessions.remove(&key);
            inner.udp_by_id.remove(&id);
        }
        // Cap (tun udp_nat_max, sing-tun freelru): evict the
        // least-recently-active session.
        let max = if self.config.udp_nat_max == 0 {
            FLOW_TABLE_CAPACITY
        } else {
            self.config.udp_nat_max as usize
        };
        while inner.udp_by_id.len() >= max {
            let oldest = inner
                .udp_by_id
                .iter()
                .min_by_key(|(_, (_, session))| session.lock().unwrap().last_active)
                .map(|(id, (key, _))| (*id, *key));
            match oldest {
                Some((id, key)) => {
                    if let Some((_, session)) = inner.udp_by_id.remove(&id) {
                        session.lock().unwrap().closed = true;
                    }
                    inner.udp_sessions.remove(&key);
                    StatsInner::bump(&self.stats.udp_sessions_evicted);
                }
                None => break,
            }
        }
        let id = inner.next_udp_session;
        inner.next_udp_session += 1;
        let (target_host, target_port) = match &verdict.target {
            Some(target) => (target.host.clone(), target.port),
            None => (info.destination.ip().to_string(), info.destination.port()),
        };
        let session = Arc::new(Mutex::new(UdpAcceptSession {
            client: info.source,
            origin: info.destination,
            target_host: target_host.clone(),
            target_port,
            disable_unmapping: verdict.udp_disable_domain_unmapping,
            contacted_addrs: HashSet::from([info.destination.ip()]),
            contacted: HashSet::from([info.destination]),
            refs: 1,
            last_active: now,
            closed: false,
        }));
        inner.udp_sessions.insert(key, id);
        inner.udp_by_id.insert(id, (key, session));
        id
    }

    fn detach_udp_session(&self, inner: &mut Inner, id: u64) {
        let remove = match inner.udp_by_id.get(&id) {
            Some((_, session)) => {
                let mut session = session.lock().unwrap();
                session.refs = session.refs.saturating_sub(1);
                if session.refs == 0 {
                    session.closed = true;
                    true
                } else {
                    false
                }
            }
            None => false,
        };
        if remove {
            if let Some((key, _)) = inner.udp_by_id.remove(&id) {
                inner.udp_sessions.remove(&key);
            }
        }
    }

    /// Record a forward packet on an existing session
    /// (filtering contacted set + activity).
    fn touch_udp_session(&self, inner: &Inner, id: u64, info: &PacketInfo, now: Instant) {
        if let Some((_, session)) = inner.udp_by_id.get(&id) {
            let mut session = session.lock().unwrap();
            session.last_active = now;
            session.contacted_addrs.insert(info.destination.ip());
            session.contacted.insert(info.destination);
        }
        StatsInner::bump(&self.stats.udp_accepted);
    }

    /// Return path for accepted UDP replies (engine packet
    /// connection -> dispatcher): NAT filtering, domain
    /// unmapping, packet synthesis to the host. This is the
    /// single NAT return path for accepted TUN UDP; the
    /// engine session table only transports datagrams.
    pub fn udp_reply(&self, session_id: u64, source: common::UdpAddr, payload: &[u8]) {
        let now = Instant::now();
        let session = {
            let inner = self.inner.lock().unwrap();
            inner
                .udp_by_id
                .get(&session_id)
                .map(|(_, session)| session.clone())
        };
        let Some(session) = session else {
            StatsInner::bump(&self.stats.udp_reply_filtered);
            return;
        };
        let packet = {
            let mut session = session.lock().unwrap();
            if session.closed {
                StatsInner::bump(&self.stats.udp_reply_filtered);
                return;
            }
            // Domain unmapping (route/conn.go NAT packet conn):
            // a reply from the session destination is presented
            // as the original packet destination (FakeIP /
            // override origin), unless
            // udp_disable_domain_unmapping keeps the resolved
            // IP and maps only an overridden port back.
            let source_ip = source.ip();
            let target_ip = session.target_host.parse::<IpAddr>().ok();
            let from_destination = source.port == session.target_port
                && match (target_ip, source_ip) {
                    (Some(target), Some(reply)) => target == reply,
                    (None, Some(_)) => true,
                    _ => false,
                };
            let (reply_ip, reply_port) = if from_destination && !session.disable_unmapping {
                if source_ip != Some(session.origin.ip()) || source.port != session.origin.port() {
                    StatsInner::bump(&self.stats.udp_unmapped);
                }
                (Some(session.origin.ip()), session.origin.port())
            } else if from_destination && session.disable_unmapping {
                // Unidirectional port NAT: keep resolved IP,
                // map overridden port back to the origin port.
                (source_ip, session.origin.port())
            } else {
                (source_ip, source.port)
            };
            // Filtering (sing-tun udp_nat.go allowPeer) applies
            // to the presented source, as upstream where the
            // NAT conn rewrites before the writer filters.
            let allowed = match self.config.udp_filtering {
                NatBehavior::EndpointIndependent => true,
                NatBehavior::AddressDependent => {
                    reply_ip.is_some_and(|ip| session.contacted_addrs.contains(&ip))
                }
                NatBehavior::AddressAndPortDependent => reply_ip
                    .is_some_and(|ip| session.contacted.contains(&SocketAddr::new(ip, reply_port))),
            };
            if !allowed {
                StatsInner::bump(&self.stats.udp_reply_filtered);
                return;
            }
            let Some(reply_ip) = reply_ip else {
                // Domain reply source with nothing to unmap to:
                // cannot synthesize a packet.
                StatsInner::bump(&self.stats.udp_reply_filtered);
                return;
            };
            session.last_active = now;
            common::build_udp_packet(
                reply_ip,
                reply_port,
                session.client.ip(),
                session.client.port(),
                payload,
            )
        };
        if !packet.is_empty() && self.send_host(packet) {
            StatsInner::bump(&self.stats.udp_returned);
        }
    }

    /// Unified host-egress backpressure policy: non-blocking
    /// enqueue; a full/closed host queue drops the packet and
    /// counts host_queue_dropped. Success counters are bumped
    /// by callers only when this returns true — an unsent
    /// packet is never counted as returned.
    fn send_host(&self, packet: Vec<u8>) -> bool {
        match self.host_tx.try_send(packet) {
            Ok(()) => true,
            Err(_) => {
                StatsInner::bump(&self.stats.host_queue_dropped);
                false
            }
        }
    }

    /// Accepted-UDP session count (tests/stats).
    pub fn udp_session_count(&self) -> usize {
        self.inner.lock().unwrap().udp_by_id.len()
    }

    /// Ingress ICMP error (host-generated): translate and
    /// forward through the matching flow port, or apply its
    /// effect to an accepted UDP session. `None` = not ours,
    /// the stack handles it (accepted-TCP PMTU).
    fn handle_ingress_icmp_error(&self, packet: &[u8]) -> Option<Vec<DispatchOutput>> {
        let (embedded, embedded_offset) = embedded_info(packet)?;
        let parsed = parse_ip(packet)?;
        let mut inner = self.inner.lock().unwrap();
        // Forwarded flow, quoted in either direction.
        for key in [
            FlowKey {
                protocol: embedded.protocol,
                source: embedded.source,
                destination: embedded.destination,
            },
            FlowKey {
                protocol: embedded.protocol,
                source: embedded.destination,
                destination: embedded.source,
            },
        ] {
            let Some(entry) = inner.entries.get(&key) else {
                continue;
            };
            let EntryKind::Flow(flow) = &entry.kind else {
                continue;
            };
            if flow.closed {
                StatsInner::bump(&self.stats.icmp_error_dropped);
                return Some(vec![DispatchOutput::Consumed]);
            }
            let mut out = packet.to_vec();
            // Outer: towards the server, from the port (or the
            // client itself on routed ports).
            patch_address(&mut out, false, flow.server.ip());
            if !flow.routed {
                patch_address(&mut out, true, flow.port_addr);
            }
            {
                let embedded_mut = &mut out[embedded_offset..];
                // Embedded packet as the server saw it:
                // port_addr:selector -> server, or the reverse
                // for host-generated errors quoting a reply.
                if embedded.source == flow.client {
                    patch_address(embedded_mut, true, flow.port_addr);
                    patch_address(embedded_mut, false, flow.server.ip());
                    patch_selector(embedded_mut, &embedded, true, flow.selector);
                    if !is_icmp(embedded.protocol) {
                        patch_selector(embedded_mut, &embedded, false, flow.server.port());
                    }
                } else {
                    patch_address(embedded_mut, true, flow.server.ip());
                    patch_address(embedded_mut, false, flow.port_addr);
                    if !is_icmp(embedded.protocol) {
                        patch_selector(embedded_mut, &embedded, true, flow.server.port());
                    }
                    patch_selector(embedded_mut, &embedded, false, flow.selector);
                }
                if embedded_mut.first().map(|b| b >> 4) == Some(4) {
                    let ihl = (embedded_mut[0] & 0x0f) as usize * 4;
                    if ihl >= 20 && embedded_mut.len() >= ihl {
                        embedded_mut[10..12].copy_from_slice(&[0, 0]);
                        let sum = checksum(&embedded_mut[..ihl]);
                        embedded_mut[10..12].copy_from_slice(&sum.to_be_bytes());
                    }
                }
            }
            let outer_info = PacketInfo {
                protocol: parsed.protocol,
                source: SocketAddr::new(parsed.src, 0),
                destination: SocketAddr::new(flow.server.ip(), 0),
                payload_offset: parsed.payload_offset,
                tcp_flags: 0,
                icmp_type: 0,
            };
            fix_checksums(&mut out, &outer_info, false);
            let port = flow.port.clone();
            drop(inner);
            if port.write_packets(&[out]).is_ok() {
                StatsInner::bump(&self.stats.icmp_error_translated);
            } else {
                StatsInner::bump(&self.stats.icmp_error_dropped);
            }
            return Some(vec![DispatchOutput::Consumed]);
        }
        // Accepted UDP session: unreachable/time-exceeded
        // quoting either direction closes the session
        // (sing-tun deliverError); Packet Too Big is absorbed
        // (no per-session PMTU state to clamp).
        if embedded.protocol == PROTO_UDP {
            let icmp_type = packet[parsed.payload_offset];
            let icmp_code = packet[parsed.payload_offset + 1];
            let too_big = (parsed.protocol == PROTO_ICMPV4 && icmp_type == 3 && icmp_code == 4)
                || (parsed.protocol == PROTO_ICMPV6 && icmp_type == 2);
            let session_id = inner.udp_by_id.iter().find_map(|(id, (_, session))| {
                let session = session.lock().unwrap();
                let quoted_reply = embedded.destination == session.client
                    && (session.contacted.contains(&embedded.source)
                        || session.contacted_addrs.contains(&embedded.source.ip()));
                let quoted_send = embedded.source == session.client
                    && (session.contacted.contains(&embedded.destination)
                        || session.contacted_addrs.contains(&embedded.destination.ip()));
                (quoted_reply || quoted_send).then_some(*id)
            });
            if let Some(id) = session_id {
                if too_big {
                    StatsInner::bump(&self.stats.icmp_error_translated);
                    return Some(vec![DispatchOutput::Consumed]);
                }
                if let Some((key, session)) = inner.udp_by_id.remove(&id) {
                    session.lock().unwrap().closed = true;
                    inner.udp_sessions.remove(&key);
                }
                // Tombstone accept entries bound to the session
                // so in-flight packets drop instead of
                // recreating instantly; the next flow after the
                // tombstone re-judges.
                let keys: Vec<FlowKey> = inner
                    .entries
                    .iter()
                    .filter(|(_, entry)| {
                        matches!(&entry.kind, EntryKind::Accept(state) if state.udp_session == Some(id))
                    })
                    .map(|(key, _)| *key)
                    .collect();
                let now = Instant::now();
                for key in keys {
                    // Session already removed; clear the binding
                    // so tombstone does not double-detach.
                    if let Some(entry) = inner.entries.get_mut(&key) {
                        if let EntryKind::Accept(state) = &mut entry.kind {
                            state.udp_session = None;
                        }
                    }
                    self.tombstone(&mut inner, key, now);
                }
                StatsInner::bump(&self.stats.icmp_error_translated);
                return Some(vec![DispatchOutput::Consumed]);
            }
        }
        None
    }

    fn install_simple(
        &self,
        inner: &mut Inner,
        key: FlowKey,
        kind: EntryKind,
        protocol: u8,
        now: Instant,
    ) {
        let idle = self.idle_timeout(protocol, false);
        self.insert_entry(
            inner,
            key,
            Entry {
                kind,
                idle,
                deadline: now + idle,
            },
            now,
        );
    }

    fn install_accept(
        &self,
        inner: &mut Inner,
        key: FlowKey,
        info: &PacketInfo,
        packet: Vec<u8>,
        verdict: FlowVerdict,
        now: Instant,
    ) -> Vec<DispatchOutput> {
        StatsInner::bump(&self.stats.accepted);
        if verdict.bypass {
            StatsInner::bump(&self.stats.bypass_accepted);
        }
        // Accepted non-echo ICMP: no proxy protocol carries
        // it (only direct/bridge/endpoint flow ports do, and
        // those verdicts are Flow). Addressed to the stack
        // itself (local-stack verdict) it is answered
        // locally where a reply exists (timestamp /
        // information); otherwise drop counted. Cache the
        // accept so later packets do not re-judge.
        if is_icmp(info.protocol) && icmp_kind(info.protocol, info.icmp_type) == IcmpKind::Info {
            let reply = if verdict.local_stack {
                build_icmp_info_reply(&packet)
            } else {
                Vec::new()
            };
            self.install_simple(
                inner,
                key,
                EntryKind::Accept(Box::new(AcceptState {
                    verdict,
                    udp_session: None,
                })),
                info.protocol,
                now,
            );
            if reply.is_empty() {
                StatsInner::bump(&self.stats.icmp_error_dropped);
                return vec![DispatchOutput::Consumed];
            }
            return vec![DispatchOutput::Reply(reply)];
        }
        let session = if info.protocol == PROTO_UDP {
            StatsInner::bump(&self.stats.udp_accepted);
            Some(self.attach_udp_session(inner, info, &verdict, now))
        } else {
            None
        };
        let idle = match (info.protocol, verdict.udp_timeout) {
            // B-T5: capped by the TUN inbound udp_timeout.
            (PROTO_UDP, Some(timeout)) if !timeout.is_zero() => {
                timeout.min(self.config.udp_timeout)
            }
            _ => self.idle_timeout(info.protocol, false),
        };
        self.insert_entry(
            inner,
            key,
            Entry {
                kind: EntryKind::Accept(Box::new(AcceptState {
                    verdict: verdict.clone(),
                    udp_session: session,
                })),
                idle,
                deadline: now + idle,
            },
            now,
        );
        vec![self.accept_output(info, packet, verdict, session)]
    }

    fn install(
        self: &Arc<Self>,
        inner: &mut Inner,
        key: FlowKey,
        info: &PacketInfo,
        packet: Vec<u8>,
        mut verdict: FlowVerdict,
        now: Instant,
    ) -> Vec<DispatchOutput> {
        if verdict.action == FlowAction::Bypass && verdict.port.is_some() {
            verdict.action = FlowAction::Flow;
        }
        match verdict.action.clone() {
            FlowAction::Flow => {
                if let Some(port) = verdict.port.clone() {
                    match self.create_flow(inner, key, info, &verdict, port) {
                        CreateFlow::Ok(mut flow) => {
                            // Attach the tracker handle before
                            // the first packet is forwarded.
                            if let Some(tracker) = &flow.tracker {
                                tracker.attach_flow(Arc::new(DispatcherFlowHandle {
                                    dispatcher: Arc::downgrade(self),
                                    key,
                                }));
                            }
                            if info.protocol == PROTO_TCP && info.tcp_flags & 0x01 != 0 {
                                flow.fin_forward = true;
                            }
                            let idle = self.flow_idle(&flow);
                            inner.reverse.insert(flow.reverse_key, key);
                            let outputs = self.forward_to_port(&mut flow, info, &packet);
                            self.insert_entry(
                                inner,
                                key,
                                Entry {
                                    kind: EntryKind::Flow(flow),
                                    idle,
                                    deadline: now + idle,
                                },
                                now,
                            );
                            return outputs;
                        }
                        CreateFlow::Exhausted => {
                            StatsInner::bump(&self.stats.selector_exhausted);
                            if inner
                                .exhausted_log_at
                                .is_none_or(|at| now.duration_since(at) >= EXHAUSTED_LOG_INTERVAL)
                            {
                                inner.exhausted_log_at = Some(now);
                                inner.exhausted_pending_log = true;
                            }
                            if let Some(tracker) = &verdict.tracker {
                                tracker.close_flow(FlowCloseReason::Reset);
                            }
                            self.install_simple(
                                inner,
                                key,
                                EntryKind::Reject(option::RejectMethod::Default),
                                info.protocol,
                                now,
                            );
                            return vec![self.reject_output(
                                info,
                                &packet,
                                option::RejectMethod::Default,
                            )];
                        }
                        CreateFlow::Unsupported => {}
                    }
                }
                // No usable port: accept fallback. The flow
                // tracker must not leak its registration.
                if let Some(tracker) = &verdict.tracker {
                    tracker.close_flow(FlowCloseReason::Reset);
                }
                verdict.port = None;
                verdict.tracker = None;
                self.install_accept(inner, key, info, packet, verdict, now)
            }
            FlowAction::Reject { method, .. } => {
                self.install_simple(inner, key, EntryKind::Reject(method), info.protocol, now);
                vec![self.reject_output(info, &packet, method)]
            }
            FlowAction::Drop => {
                self.install_simple(inner, key, EntryKind::Drop, info.protocol, now);
                StatsInner::bump(&self.stats.dropped);
                vec![DispatchOutput::Consumed]
            }
            FlowAction::HijackDns => {
                if info.protocol == PROTO_UDP {
                    self.install_simple(inner, key, EntryKind::HijackDns, info.protocol, now);
                    StatsInner::bump(&self.stats.hijacked);
                    vec![DispatchOutput::Dns { packet }]
                } else {
                    self.install_accept(inner, key, info, packet, verdict, now)
                }
            }
            FlowAction::Accept | FlowAction::Bypass => {
                self.install_accept(inner, key, info, packet, verdict, now)
            }
        }
    }

    fn ensure_attached(
        self: &Arc<Self>,
        inner: &mut Inner,
        port: &Arc<dyn FlowPort>,
    ) -> Result<usize, ()> {
        let id = port_id(port);
        if inner.attached.contains_key(&id) {
            return Ok(id);
        }
        let return_path: Arc<dyn FlowReturn> = Arc::new(PortReturn {
            dispatcher: Arc::downgrade(self),
            port_id: id,
        });
        port.attach_return(return_path.clone()).map_err(|_| ())?;
        inner.attached.insert(
            id,
            AttachedPort {
                port: port.clone(),
                return_path,
            },
        );
        Ok(id)
    }

    fn create_flow(
        self: &Arc<Self>,
        inner: &mut Inner,
        key: FlowKey,
        info: &PacketInfo,
        verdict: &FlowVerdict,
        port: Arc<dyn FlowPort>,
    ) -> CreateFlow {
        let (v4, v6) = port.port_addresses();
        let port_addr = if info.source.is_ipv6() { v6 } else { v4 };
        let Some(port_addr) = port_addr else {
            return CreateFlow::Unsupported;
        };
        let mut effective_mtu = port.port_mtu();
        if self.config.mtu != 0 && (effective_mtu == 0 || self.config.mtu < effective_mtu) {
            effective_mtu = self.config.mtu;
        }
        if info.source.is_ipv6() && effective_mtu != 0 && effective_mtu < 1280 {
            return CreateFlow::Unsupported;
        }
        let client_dst = info.destination;
        let mut server = client_dst;
        if let Some(destination) = verdict.destination {
            if destination.is_ipv6() != client_dst.is_ipv6() {
                return CreateFlow::Unsupported;
            }
            server.set_ip(destination.ip());
            if destination.port() != 0 && !is_icmp(info.protocol) {
                server.set_port(destination.port());
            }
        }
        let Ok(id) = self.ensure_attached(inner, &port) else {
            return CreateFlow::Unsupported;
        };
        let routed = port.routed();
        let nat_addr = if routed { info.source.ip() } else { port_addr };
        // UDP mapping reuse: same client (per mapping mode)
        // keeps its selector.
        let mapping_key = if info.protocol == PROTO_UDP {
            Some(MappingKey {
                port_id: id,
                client: info.source,
                server_addr: match self.config.udp_mapping {
                    NatBehavior::EndpointIndependent => None,
                    _ => Some(server.ip()),
                },
                server_port: match self.config.udp_mapping {
                    NatBehavior::AddressAndPortDependent => Some(server.port()),
                    _ => None,
                },
            })
        } else {
            None
        };
        let selector = if let Some(mapping_key) = &mapping_key {
            if let Some(mapping) = inner.mappings.get_mut(mapping_key) {
                mapping.refs += 1;
                mapping.contacted_addrs.insert(server.ip());
                mapping.contacted.insert(server);
                Some(mapping.selector)
            } else {
                None
            }
        } else {
            None
        };
        let selector = match selector {
            Some(selector) => selector,
            None => {
                // Preserve the client's selector when claimable,
                // else scan the ephemeral range.
                let client_selector = info.source.port();
                let try_claim = |candidate: u16| {
                    claim_selector(&ReservationKey {
                        port_id: id,
                        protocol: info.protocol,
                        port_addr: nat_addr,
                        selector: candidate,
                        server: if info.protocol == PROTO_UDP {
                            None
                        } else {
                            Some(server)
                        },
                    })
                };
                if client_selector != 0 && try_claim(client_selector) {
                    client_selector
                } else {
                    let range = (SELECTOR_MAX - SELECTOR_MIN) as u32 + 1;
                    let mut claimed = None;
                    for _ in 0..range {
                        inner.selector_counter = inner.selector_counter.wrapping_add(1);
                        let candidate = SELECTOR_MIN + (inner.selector_counter % range) as u16;
                        if try_claim(candidate) {
                            claimed = Some(candidate);
                            break;
                        }
                    }
                    match claimed {
                        Some(selector) => selector,
                        None => return CreateFlow::Exhausted,
                    }
                }
            }
        };
        if let Some(mapping_key) = &mapping_key {
            inner
                .mappings
                .entry(mapping_key.clone())
                .or_insert_with(|| MappingState {
                    selector,
                    port_addr,
                    anchor: key,
                    refs: 1,
                    contacted_addrs: HashSet::from([server.ip()]),
                    contacted: HashSet::from([server]),
                });
        }
        let reverse_key = ReverseKey {
            port_id: id,
            protocol: info.protocol,
            // ICMP identifier is the selector on both sides:
            // the reply source carries the selector, not the
            // client's original identifier.
            source: if is_icmp(info.protocol) {
                SocketAddr::new(server.ip(), selector)
            } else {
                server
            },
            destination: SocketAddr::new(port_addr, selector),
        };
        CreateFlow::Ok(Box::new(FlowState {
            port,
            port_id: id,
            protocol: info.protocol,
            client: info.source,
            client_dst,
            server,
            port_addr,
            selector,
            routed,
            effective_mtu,
            tracker: verdict.tracker.clone(),
            established: false,
            fin_forward: false,
            fin_reverse: false,
            closed: false,
            reported: false,
            udp_timeout: verdict.udp_timeout,
            reverse_key,
            mapping_key,
            last_reverse: None,
        }))
    }

    fn forward_to_port(
        &self,
        flow: &mut FlowState,
        info: &PacketInfo,
        packet: &[u8],
    ) -> Vec<DispatchOutput> {
        let rewritten = rewrite_packet(
            packet,
            info,
            if flow.routed {
                None
            } else {
                Some(flow.port_addr)
            },
            Some(flow.selector),
            if flow.server.ip() != flow.client_dst.ip() {
                Some(flow.server.ip())
            } else {
                None
            },
            if flow.server.port() != flow.client_dst.port() && !is_icmp(info.protocol) {
                Some(flow.server.port())
            } else {
                None
            },
            flow.effective_mtu,
        );
        if let Some(tracker) = &flow.tracker {
            tracker.count_forward(packet.len());
        }
        match relay_packets(rewritten, info, flow.effective_mtu) {
            Relay::Packets(packets) => {
                StatsInner::bump(&self.stats.flow_forwarded);
                if is_icmp(info.protocol)
                    && icmp_kind(info.protocol, info.icmp_type) == IcmpKind::Info
                {
                    StatsInner::bump(&self.stats.icmp_non_echo_forwarded);
                }
                if flow.port.write_packets(&packets).is_err() {
                    StatsInner::bump(&self.stats.flow_write_errors);
                    if is_icmp(info.protocol) {
                        StatsInner::bump(&self.stats.icmp_write_errors);
                    }
                }
                vec![DispatchOutput::Consumed]
            }
            Relay::TooBig(ptb) => vec![DispatchOutput::Reply(ptb)],
            Relay::Drop => vec![DispatchOutput::Consumed],
        }
    }

    /// Offer one return packet from a port. True = consumed.
    fn handle_return(&self, port_id: usize, packet: &[u8]) -> bool {
        let now = Instant::now();
        // ICMP errors quote the forwarded packet; translate
        // through the embedded flow.
        if let Some(translated) = self.translate_icmp_error(port_id, packet, now) {
            return translated;
        }
        let Some(info) = packet_info(packet) else {
            return false;
        };
        let reverse_key = ReverseKey {
            port_id,
            protocol: info.protocol,
            source: info.source,
            destination: info.destination,
        };
        let mut inner = self.inner.lock().unwrap();
        let key = match inner.reverse.get(&reverse_key).copied() {
            Some(key) => key,
            None => {
                // UDP mapping fallback (endpoint/address
                // dependent filtering).
                if info.protocol != PROTO_UDP {
                    return false;
                }
                let Some(anchor) = self.mapping_fallback(&inner, port_id, &info) else {
                    return false;
                };
                anchor
            }
        };
        let Some(mut entry) = inner.entries.remove(&key) else {
            return false;
        };
        let flow = match &mut entry.kind {
            EntryKind::Flow(flow) => flow,
            EntryKind::Tombstone(_) => {
                inner.entries.insert(key, entry);
                StatsInner::bump(&self.stats.tombstone_dropped);
                return true;
            }
            _ => {
                inner.entries.insert(key, entry);
                return false;
            }
        };
        if flow.closed {
            entry.kind = EntryKind::Tombstone(match entry.kind {
                EntryKind::Flow(flow) => Some(flow),
                _ => unreachable!(),
            });
            entry.idle = TOMBSTONE_TIMEOUT;
            entry.deadline = now + TOMBSTONE_TIMEOUT;
            inner.entries.insert(key, entry);
            StatsInner::bump(&self.stats.tombstone_dropped);
            return true;
        }
        flow.last_reverse = Some(now);
        let mut finished = false;
        let mut reset = false;
        if info.protocol == PROTO_TCP {
            if info.tcp_flags & 0x04 != 0 {
                reset = true;
            }
            if info.tcp_flags & 0x01 != 0 {
                flow.fin_reverse = true;
            } else if flow.fin_forward && flow.fin_reverse {
                finished = true;
            }
            // SYN-ACK establishes the flow.
            if info.tcp_flags & 0x12 == 0x12 && !flow.established {
                flow.established = true;
                if let Some(tracker) = &flow.tracker {
                    tracker.flow_established();
                }
            }
        } else if !flow.established {
            flow.established = true;
            if let Some(tracker) = &flow.tracker {
                tracker.flow_established();
            }
        }
        // Reverse rewrite: destination back to the client,
        // source back to the original destination on DNAT.
        let exact = info.source == flow.server
            || (is_icmp(info.protocol) && info.source.ip() == flow.server.ip());
        let rewritten = rewrite_packet(
            packet,
            &info,
            if exact && flow.server.ip() != flow.client_dst.ip() {
                Some(flow.client_dst.ip())
            } else {
                None
            },
            if exact && flow.server.port() != flow.client_dst.port() && !is_icmp(info.protocol) {
                Some(flow.client_dst.port())
            } else {
                None
            },
            Some(flow.client.ip()),
            Some(flow.client.port()),
            flow.effective_mtu,
        );
        if let Some(tracker) = &flow.tracker {
            tracker.count_reverse(packet.len());
        }
        entry.idle = self.flow_idle(flow);
        entry.deadline = now + entry.idle;
        match relay_packets(rewritten, &info, flow.effective_mtu) {
            Relay::Packets(packets) => {
                for packet in packets {
                    if self.send_host(packet) {
                        StatsInner::bump(&self.stats.flow_returned);
                        if is_icmp(info.protocol) {
                            StatsInner::bump(&self.stats.icmp_returned);
                        }
                    }
                }
            }
            Relay::TooBig(ptb) => {
                // PTB towards the server through the port.
                let _ = flow.port.write_packets(&[ptb]);
            }
            Relay::Drop => {}
        }
        if reset {
            self.report_close(flow, FlowCloseReason::Reset);
            entry.kind = EntryKind::Tombstone(match entry.kind {
                EntryKind::Flow(flow) => Some(flow),
                _ => unreachable!(),
            });
            entry.idle = TOMBSTONE_TIMEOUT;
            entry.deadline = now + TOMBSTONE_TIMEOUT;
        } else if finished {
            self.report_close(flow, FlowCloseReason::Finished);
        }
        inner.entries.insert(key, entry);
        true
    }

    fn mapping_fallback(
        &self,
        inner: &Inner,
        port_id: usize,
        info: &PacketInfo,
    ) -> Option<FlowKey> {
        // Find a mapping whose selector/port address matches
        // the return destination and whose filtering mode
        // admits this peer.
        for (key, mapping) in &inner.mappings {
            if key.port_id != port_id
                || mapping.selector != info.destination.port()
                || mapping.port_addr != info.destination.ip()
            {
                continue;
            }
            let allowed = match self.config.udp_filtering {
                NatBehavior::EndpointIndependent => true,
                NatBehavior::AddressDependent => {
                    mapping.contacted_addrs.contains(&info.source.ip())
                }
                NatBehavior::AddressAndPortDependent => mapping.contacted.contains(&info.source),
            };
            if allowed {
                return Some(mapping.anchor);
            }
        }
        None
    }

    /// Translate an ICMP error quoting a forwarded packet.
    /// `None` = not an ICMP error for a known flow (pass on).
    fn translate_icmp_error(&self, port_id: usize, packet: &[u8], now: Instant) -> Option<bool> {
        let parsed = parse_ip(packet)?;
        // All error types, including ICMPv6 Packet Too Big
        // (type 2) and ICMPv4 source-quench/redirect.
        if icmp_kind(parsed.protocol, *packet.get(parsed.payload_offset)?) != IcmpKind::Error {
            return None;
        }
        let (embedded_info, embedded_offset) = embedded_info(packet)?;
        let reverse_key = ReverseKey {
            port_id,
            protocol: embedded_info.protocol,
            source: embedded_info.destination,
            destination: embedded_info.source,
        };
        let mut inner = self.inner.lock().unwrap();
        let key = match inner.reverse.get(&reverse_key).copied() {
            Some(key) => key,
            None => {
                // UDP mapping fallback: the error quotes a
                // packet to a peer other than the flow's first
                // server, but the selector/port address identify
                // the mapping (filtering applies to the quoted
                // destination as the peer).
                if embedded_info.protocol != PROTO_UDP {
                    return None;
                }
                let probe = PacketInfo {
                    protocol: PROTO_UDP,
                    source: embedded_info.destination,
                    destination: embedded_info.source,
                    payload_offset: 0,
                    tcp_flags: 0,
                    icmp_type: 0,
                };
                self.mapping_fallback(&inner, port_id, &probe)?
            }
        };
        let entry = inner.entries.get_mut(&key)?;
        let flow = match &mut entry.kind {
            EntryKind::Flow(flow) => flow,
            EntryKind::Tombstone(_) => {
                StatsInner::bump(&self.stats.tombstone_dropped);
                return Some(true);
            }
            _ => return None,
        };
        if flow.closed {
            StatsInner::bump(&self.stats.tombstone_dropped);
            return Some(true);
        }
        flow.last_reverse = Some(now);
        let mut out = packet.to_vec();
        // Outer destination back to the client; outer source
        // back to the original destination on DNAT.
        patch_address(&mut out, false, flow.client.ip());
        if flow.server.ip() != flow.client_dst.ip() {
            patch_address(&mut out, true, flow.client_dst.ip());
        }
        // Embedded packet: source back to the client tuple,
        // destination back to the original destination. For a
        // mapping-fallback peer the quoted destination is the
        // peer the client actually sent to, kept as-is.
        let exact = embedded_info.destination == flow.server;
        {
            let embedded_mut = &mut out[embedded_offset..];
            patch_address(embedded_mut, true, flow.client.ip());
            if exact {
                patch_address(embedded_mut, false, flow.client_dst.ip());
            }
            patch_selector(embedded_mut, &embedded_info, true, flow.client.port());
            if exact && !is_icmp(embedded_info.protocol) {
                patch_selector(embedded_mut, &embedded_info, false, flow.client_dst.port());
            }
            if embedded_mut.first().map(|b| b >> 4) == Some(4) {
                let ihl = (embedded_mut[0] & 0x0f) as usize * 4;
                if ihl >= 20 && embedded_mut.len() >= ihl {
                    embedded_mut[10..12].copy_from_slice(&[0, 0]);
                    let sum = checksum(&embedded_mut[..ihl]);
                    embedded_mut[10..12].copy_from_slice(&sum.to_be_bytes());
                }
            }
        }
        let outer_info = PacketInfo {
            protocol: parsed.protocol,
            source: SocketAddr::new(parsed.src, 0),
            destination: SocketAddr::new(flow.client.ip(), 0),
            payload_offset: parsed.payload_offset,
            tcp_flags: 0,
            icmp_type: 0,
        };
        fix_checksums(&mut out, &outer_info, false);
        if let Some(tracker) = &flow.tracker {
            tracker.count_reverse(packet.len());
        }
        if self.send_host(out) {
            StatsInner::bump(&self.stats.flow_returned);
            StatsInner::bump(&self.stats.icmp_error_translated);
        }
        Some(true)
    }

    /// Periodic sweep (30s gate, 2048 entries per pass):
    /// expired entries are removed with timeout/finished,
    /// closed flows tombstone.
    pub fn sweep(&self) {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        if now.duration_since(inner.last_sweep) < SWEEP_INTERVAL {
            return;
        }
        inner.last_sweep = now;
        self.sweep_locked(&mut inner, now);
    }

    fn sweep_locked(&self, inner: &mut Inner, now: Instant) {
        let keys: Vec<FlowKey> = inner.entries.keys().take(SWEEP_LIMIT).copied().collect();
        for key in keys {
            let Some(entry) = inner.entries.get(&key) else {
                continue;
            };
            if self.entry_expired(inner, entry, now) {
                // Reverse activity may have extended the flow
                // past its forward deadline.
                let extended = match &entry.kind {
                    EntryKind::Flow(flow) => flow
                        .last_reverse
                        .is_some_and(|last| now <= last + entry.idle),
                    _ => false,
                };
                if extended {
                    if let Some(entry) = inner.entries.get_mut(&key) {
                        if let EntryKind::Flow(flow) = &entry.kind {
                            if let Some(last) = flow.last_reverse {
                                entry.deadline = last + entry.idle;
                            }
                        }
                    }
                    continue;
                }
                self.remove_entry(inner, key, FlowCloseReason::Timeout);
                StatsInner::bump(&self.stats.expired);
            } else if matches!(&entry.kind, EntryKind::Flow(flow) if flow.closed) {
                self.tombstone(inner, key, now);
            }
        }
    }

    /// Test hook: sweep at an explicit time.
    #[cfg(test)]
    pub fn sweep_at(&self, now: Instant) {
        let mut inner = self.inner.lock().unwrap();
        inner.last_sweep = now;
        self.sweep_locked(&mut inner, now);
    }

    /// Test hook: entry count.
    #[cfg(test)]
    pub fn entry_count(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    /// Whether the periodic sweep has anything to expire:
    /// flow entries, held judging packets, accepted-UDP
    /// sessions, or a pending exhausted-selector log. The
    /// stack loop uses this to sleep indefinitely when the
    /// dispatcher is empty instead of waking on a cadence.
    pub fn has_sweepable_state(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        !inner.entries.is_empty()
            || !inner.judging.is_empty()
            || !inner.udp_sessions.is_empty()
            || !inner.udp_by_id.is_empty()
            || inner.exhausted_pending_log
    }

    /// Whether the selector-exhausted warning should be logged
    /// (rate-limited to once per 5s, sing-tun
    /// exhaustedLogInterval).
    pub fn take_exhausted_log(&self) -> bool {
        let mut inner = self.inner.lock().unwrap();
        std::mem::take(&mut inner.exhausted_pending_log)
    }
}

enum CreateFlow {
    Ok(Box<FlowState>),
    Unsupported,
    Exhausted,
}

impl Drop for FlowDispatcher {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.inner.lock() {
            let keys: Vec<FlowKey> = inner.entries.keys().copied().collect();
            for key in keys {
                self.remove_entry(&mut inner, key, FlowCloseReason::Reset);
            }
            for (_, attached) in inner.attached.drain() {
                attached.port.detach_return(&attached.return_path);
            }
        }
    }
}

#[cfg(test)]
mod tests;
