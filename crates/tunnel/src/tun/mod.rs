//! TUN stack/dispatch core: judge/dispatch/NAT + userspace TCP/IP stack (Phase 3f).
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Fields: `option/tun.go` (`TunInboundOptions`), platform options:
//!   `option/tun_platform.go`.
//! - Construction/defaults/validation: `protocol/tun/inbound.go`
//!   (`NewInbound`: MTU defaults, legacy-field rejection,
//!   `auto_redirect` requires `auto_route`, uid-range and MAC parsing;
//!   `Start`: platform interface `OpenInterface` vs `tun.New`, then
//!   `tun.NewStack`; `JudgeFlow`/`NewDNSPacket`/`NewConnectionEx`:
//!   DNS-hijack addresses, flow judging, connection handoff to router).
//! - Stack names and semantics: sagernet/sing-tun `stack.go`
//!   (`NewStack`: ""/"go" = sing-tun's own stack, "gvisor", "mixed",
//!   "system", unknown stack errors), `tun.go` (`DNSModeOrDefault`:
//!   empty mode = hijack when auto_route else disabled;
//!   `Inet4DNSAddress`/`Inet6DNSAddress`: explicit dns_address, else
//!   the next address after the first tun address), `flow_dns.go`
//!   (hijacked DNS packet answered with a synthesized UDP packet),
//!   `ping/destination.go` (ICMP echo forwarded via a platform ping
//!   socket, tracked by identifier/sequence).
//! - Timeouts: `constant/timeout.go` (UDPTimeout 5m, ICMPTimeout 10s).
//!
//! Flow dispatcher (sing-tun `flow.go`/`flow_dispatch.go`/
//! `flow_nat.go`/`flow_reject.go`/`flow_dns.go`, semantics
//! compared): packets are judged once via
//! [`DialContext::judge_flow`] (route pre-match), verdicts are
//! cached with tombstones and sing-tun idle timeouts
//! (established 2h4m, transitory 4m, closing 10s, UDP 5m,
//! ICMP 1m, tombstone 4m), and flow verdicts (bridge /
//! endpoint / direct-ICMP ports) are packet-forwarded with
//! dispatcher NAT without terminating TCP. See
//! `tun_dispatch.rs` for stated deviations.
//!
//! Userspace stack: own TCP engine
//! (`netstack::tcp_engine`, sing-tun 1:1 batch 2) behind the
//! flow dispatcher, in a single poll task bridged to the
//! async engine by channels. (The smoltcp fallback and its
//! `SING_BOX_TUN_TCP_ENGINE` switch were removed 2026-12-21
//! at the user's direction.) See docs/TUN.md for engine semantics
//! and stated deviations.
//!
//! Packet IO (batch 4, sing-tun `stack_go_io_linux.go` /
//! `tun_offload*.go` / `stack_go_profile.go` /
//! `stack_go_ring.go` semantics): ingress drains in batches
//! of the buffer profile's `readBatch` (full 64 / compact
//! 32), one TCP engine per device queue with symmetric
//! flow hashing (Linux `multi_queue`; host/Android fds are
//! single-queue), egress leaves on the flow's queue and the
//! Linux fd pump GRO-coalesces / GSO-splits virtio
//! aggregates. Buffer profile is the platform default
//! (compact iOS, full else — no sing-box config surface
//! selects it upstream); host memory pressure comes from
//! the oom-killer service state (Warning caps receive
//! growth, Critical shrinks to base and drops pooled slab
//! buffers).
//!
//! Stack options (batch 5, sing-tun `stack.go` NewStack):
//! ""/"go" is the own-engine userspace stack; "gvisor" runs the
//! same own engine with gVisor local-stack buffer sizes
//! (32KiB default / 128KiB max, `stack_gvisor.go`
//! isLocalStack) and accepted-ICMP echo answered locally —
//! literal gVisor netstack is not portable to Rust, so TCP
//! congestion/recovery, ECN offering and buffer growth are
//! the own engine's (stated deviations, docs/TUN.md). "system"
//! NAT-rewrites accepted TCP to a kernel listener on the
//! interface address (`stack_system.go`, see `tun_system`);
//! "mixed" is system TCP + UDP through the dispatcher NAT
//! sessions (upstream: gVisor UDP forwarder over the same
//! UDPNat). Unknown stack errors; `multi_queue` requires
//! ""/"go" (protocol/tun/inbound.go). System/mixed need a
//! next address in the first prefix per family and a
//! bindable interface address (the kernel listener); with
//! `netns` the listener socket is created inside that
//! namespace (Linux setns, upstream listenNetworkNamespace;
//! non-Linux errors explicitly). On Linux the device itself
//! is created/configured inside the namespace by
//! `platform::linux_tun` (sing-tun `netns_linux.go`).
//!
//! Explicit deviations / unimplemented (error, never silent):
//! - Platform side effects split in two: host-applied fields
//!   (auto_route, strict_route, route_address,
//!   route_exclude_address, include/exclude_package, platform
//!   http_proxy, dns_mode "native") are handed to the host through
//!   [`TunPlatform::open_tun`] exactly like libbox `OpenTun`
//!   (host applies them, e.g. VpnService.Builder); starting a tun
//!   without a host platform while any is set is a start-time error
//!   naming them as host-owned. Kernel-unimplemented fields
//!   (auto_redirect +marks/nfqueue/fallback index, iproute2 indices,
//!   netns, multi_queue, exclude_mptcp,
//!   route_address_set/route_exclude_address_set, include/exclude
//!   interface/uid/uid_range/android_user/mac) error at start
//!   listing all of them, host or not. The host owns interface
//!   creation (Android VpnService / desktop TUN fd) and hands us a
//!   packet channel via [`TunPlatform`] or `start_tun`;
//!   `interface_name` is passed to the platform, informational here.
//! - TCP flow table is capped (sing-tun go stack
//!   `flowCapacity` 16384, `stack_go_profile.go`): at capacity a
//!   new SYN evicts the oldest half-open flow, and is dropped
//!   silently when every flow is established
//!   (`stack_go_tcp_input.go` evictFlow). Half-open flows expire
//!   after the transitory timeout (4m, `flow_dispatch.go`).
//! - Accepted non-DNS UDP sessions live in the flow
//!   dispatcher (batch 3): mapping/filtering grouping,
//!   egress-interface classification, domain unmapping
//!   (`udp_disable_domain_unmapping` keeps the resolved IP),
//!   udp_nat_max cap, udp_timeout default 5m; the engine UDP
//!   session table still transports datagrams to the leaf.
//!   Unparseable UDP is dropped and counted in
//!   [`TunStats::udp_dropped`]. Non-unicast destinations
//!   (multicast/broadcast/link-local) drop before
//!   judging, as sing-tun dropNonUnicast (no config surface
//!   enables ForwardMulticast upstream).
//! - ICMP echo to a tun interface / DNS-hijack address is
//!   answered locally; echo to any other destination follows
//!   the verdict (direct/bridge/endpoint packet port, else
//!   [`DialContext::icmp_echo`] fallback) and is dropped
//!   without a fake reply when the outbound cannot carry
//!   ICMP or no reply arrives. Informational non-echo ICMP
//!   (timestamp/address-mask/information) packet-forwards
//!   through flow ports (direct ping port originates it
//!   as-is); accepted proxy leaves cannot carry ICMP
//!   upstream (no proxy protocol registers icmp), so it is
//!   dropped counted. Ingress ICMP errors translate into
//!   flow ports / close accepted UDP sessions; unsolicited
//!   echo replies and link-local control drop. A route reject rule matching the
//!   echo (network `icmp`) is honored first: method `default`
//!   answers ICMP host-unreachable, `drop` discards, `reply`
//!   answers the echo reply (option/rule_action.go reject).
//! - Route reject on tun flows (JudgeFlow): TCP method `default`
//!   (and `reply`, which is ICMP-only upstream) leaves the SYN to
//!   the stack, which answers RST; `drop` discards the SYN
//!   silently. UDP `default` answers ICMP port-unreachable,
//!   `drop` discards. Non-tun inbounds just close, as upstream.
//! - Fragmented IP packets are reassembled in a bounded cache
//!   (sing-tun `flow_fragment.go`): IPv4 always, IPv6 with the
//!   Fragment header anywhere in the extension chain (the
//!   unfragmentable part — fixed header plus extension
//!   headers before the Fragment header — is preserved and
//!   its next-header relinked, RFC 8200 section 4.5).
//!   Overlaps and incomplete sets are dropped and counted;
//!   a set that times out with its first fragment held
//!   answers ICMP time-exceeded (fragment reassembly).
//!   Upper protocols the stack does not implement (not
//!   TCP/UDP/ICMP) answer ICMP protocol-unreachable /
//!   parameter-problem instead of a silent drop, and ICMP
//!   timestamp/information requests to the tun itself are
//!   answered locally (dispatcher local-stack verdict).
//! - Ingress packets are validated before dispatch (IP total/
//!   payload length and IPv4 header checksum, TCP data offset
//!   and checksum, UDP length and checksum — zero checksum
//!   accepted for IPv4 only, per RFC 768/8200 — ICMP checksum);
//!   malformed packets are dropped, UDP ones counted in
//!   [`TunStats::udp_dropped`], so the stack and the UDP NAT
//!   path never accept corrupt packets.
//! - `address` may be empty (official `option/tun.go` has no
//!   default and no requirement; only the system stack errors,
//!   sing-tun `stack_system.go`). Without addresses there are
//!   no DNS-hijack addresses and no local ICMP answers.

use crate::tun_dispatch::{Begin, DispatchOutput, DispatcherConfig, FlowDispatcher};
use crate::tun_system::{build_tcp_rst, rewrite_tcp, system_addresses, SystemAddresses, TcpNat};
use adapter::{
    DialContext, FlowAction, FlowJudgeRequest, FlowVerdict, PacketChannel, RouteDecision,
};
use common::TunOptions;
use common::{
    build_icmp_echo_reply, build_icmp_fragment_time_exceeded, build_icmp_protocol_unreachable,
    build_udp_packet, msg, CoreError, Target,
};
use net::packet_io::{flow_hash, SlabPool};
use netstack::stack::{parse_ip, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use netstack::tcp_engine::{
    BufferProfile, ConnId, MemoryPressure, TcpEngine, TcpEngineConfig, TcpReadChunk, TcpState,
    FLAG_ACK, FLAG_SYN,
};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
mod wire;
#[allow(unused_imports)]
pub use wire::*;

#[derive(Debug, Default, Clone, Copy)]
pub struct TunStats {
    pub packets_in: u64,
    pub packets_out: u64,
    /// Egress packets dropped on a full/closed host channel
    /// (engine output is backpressured instead; this counts
    /// one-shot replies and closed-channel races).
    pub egress_dropped: u64,
    pub tcp_flows: u64,
    pub tcp_rejected: u64,
    /// SYNs dropped at flow-table capacity (all established).
    pub tcp_dropped_capacity: u64,
    /// Half-open flows evicted/expired to admit new SYNs.
    pub tcp_evicted: u64,
    /// Pure ACKs enqueued by the TCP engines, before host IO.
    pub tcp_acks_sent: u64,
    /// Subset of pure ACKs with a zero window on the wire.
    pub tcp_zero_window_acks: u64,
    /// ACKs carrying new drain credit, including piggybacks.
    pub tcp_window_update_acks: u64,
    /// Packets rejected by the engine byte cap, including retries.
    pub tcp_output_rejected: u64,
    /// Nonempty batches handed to the upstream writers.
    pub tcp_upload_batches: u64,
    /// Payload bytes in those batches, before upstream writes.
    pub tcp_upload_bytes: u64,
    /// Data reservations that found a full per-flow bridge channel.
    pub tcp_upload_full: u64,
    pub udp_dropped: u64,
    /// Packets dropped at the per-inbound UDP dispatch gate
    /// (256 in flight + engine-global 1024).
    pub udp_gate_dropped: u64,
    pub udp_forwarded: u64,
    pub udp_rejected: u64,
    pub udp_dns_hijacked: u64,
    pub icmp_echo_requests: u64,
    pub icmp_forwarded: u64,
    pub icmp_dropped: u64,
    /// ICMP packets refused by the shared per-inbound budget.
    pub icmp_rate_limited: u64,
    /// Rejected fragments, excluding pieces held for reassembly.
    pub fragments_dropped: u64,
    /// Incomplete datagrams expired, including those without a first fragment.
    pub fragment_sets_expired: u64,
    /// Invalid IP/transport input, separate from policy or capacity drops.
    pub malformed_dropped: u64,
    pub fragments_reassembled: u64,
    /// Flow dispatcher counters (tun_dispatch).
    pub dispatcher_judged: u64,
    pub dispatcher_cache_hits: u64,
    pub dispatcher_held: u64,
    pub dispatcher_flow_forwarded: u64,
    pub dispatcher_flow_returned: u64,
    pub dispatcher_tombstone_dropped: u64,
    pub dispatcher_bypass_accepted: u64,
    pub dispatcher_udp_returned: u64,
    pub dispatcher_udp_unmapped: u64,
    pub dispatcher_non_unicast_dropped: u64,
    /// Device queues / per-queue engines (multi_queue).
    pub queue_count: u64,
    /// Ingress batches drained from the packet channel(s)
    /// and packets they carried (packet-IO batch).
    pub ingress_batches: u64,
    pub ingress_batch_packets: u64,
    /// Stack turns with 1, 2-3, 4-7, 8-15, 16-31, 32-63 and 64+ frames.
    /// This measures what could be coalesced, not device syscall sizes.
    pub ingress_batch_sizes: [u64; 7],
    /// Current host memory pressure: 0 none, 1 warning,
    /// 2 critical (sing-tun MemoryPressure).
    pub memory_pressure: u64,
    /// Live system/mixed TCP NAT sessions (stack_system_nat).
    pub system_nat_sessions: u64,
    /// Live dispatcher accepted-UDP sessions (gauge, not a
    /// counter; `service.memoryStats` udpFlows component).
    pub dispatcher_udp_sessions: u64,
    /// Dispatcher accepted-UDP session-table estimate
    /// (`service.memoryStats` udpStateEstimate component).
    pub dispatcher_udp_state_estimate: u64,
}

#[derive(Default)]
pub(crate) struct StatsInner {
    packets_in: AtomicU64,
    packets_out: AtomicU64,
    egress_dropped: AtomicU64,
    tcp_flows: AtomicU64,
    tcp_rejected: AtomicU64,
    tcp_dropped_capacity: AtomicU64,
    tcp_evicted: AtomicU64,
    tcp_acks_sent: AtomicU64,
    tcp_zero_window_acks: AtomicU64,
    tcp_window_update_acks: AtomicU64,
    tcp_output_rejected: AtomicU64,
    tcp_upload_batches: AtomicU64,
    tcp_upload_bytes: AtomicU64,
    tcp_upload_full: AtomicU64,
    udp_dropped: AtomicU64,
    /// Per-inbound UDP dispatch gate (runtime::UdpGate):
    /// bounds per-packet spawn concurrency for DNS hijack
    /// and UDP forwarding on this TUN inbound.
    udp_gate: std::sync::OnceLock<Arc<runtime::UdpGate>>,
    udp_forwarded: AtomicU64,
    udp_rejected: AtomicU64,
    udp_dns_hijacked: AtomicU64,
    icmp_echo_requests: AtomicU64,
    icmp_forwarded: AtomicU64,
    icmp_dropped: AtomicU64,
    icmp_rate_limited: AtomicU64,
    fragments_dropped: AtomicU64,
    fragment_sets_expired: AtomicU64,
    malformed_dropped: AtomicU64,
    fragments_reassembled: AtomicU64,
    queue_count: AtomicU64,
    ingress_batches: AtomicU64,
    ingress_batch_packets: AtomicU64,
    ingress_batch_sizes: [AtomicU64; 7],
    memory_pressure: AtomicU64,
    system_nat_sessions: AtomicU64,
    dispatcher: std::sync::Mutex<Option<std::sync::Weak<FlowDispatcher>>>,
    icmp_limiter: Arc<std::sync::Mutex<crate::tun_dispatch::IcmpRateLimiter>>,
}

impl StatsInner {
    fn udp_gate(&self) -> Arc<runtime::UdpGate> {
        self.udp_gate
            .get_or_init(|| Arc::new(runtime::UdpGate::new(runtime::UDP_PER_INBOUND_LIMIT)))
            .clone()
    }

    fn merge_tcp(
        &self,
        last: &mut netstack::tcp_engine::TcpEngineStats,
        current: netstack::tcp_engine::TcpEngineStats,
    ) {
        // Each queue owns one engine for its lifetime. Avoid atomic
        // writes for unchanged counters on every idle service pass.
        for (counter, delta) in [
            (
                &self.tcp_dropped_capacity,
                current.syn_dropped_capacity - last.syn_dropped_capacity,
            ),
            (
                &self.tcp_evicted,
                current.flows_evicted - last.flows_evicted,
            ),
            (&self.tcp_acks_sent, current.acks_sent - last.acks_sent),
            (
                &self.tcp_zero_window_acks,
                current.zero_window_acks - last.zero_window_acks,
            ),
            (
                &self.tcp_window_update_acks,
                current.window_update_acks - last.window_update_acks,
            ),
            (
                &self.tcp_output_rejected,
                current.out_dropped - last.out_dropped,
            ),
        ] {
            if delta != 0 {
                counter.fetch_add(delta, Ordering::Relaxed);
            }
        }
        *last = current;
    }

    fn snapshot(&self) -> TunStats {
        let (dispatcher, dispatcher_udp_sessions, dispatcher_udp_state_estimate) = self
            .dispatcher
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|weak| weak.upgrade())
            .map(|dispatcher| {
                (
                    dispatcher.stats(),
                    dispatcher.udp_session_count() as u64,
                    dispatcher.udp_state_estimate() as u64,
                )
            })
            .unwrap_or_default();
        TunStats {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed) + dispatcher.host_enqueued,
            egress_dropped: self.egress_dropped.load(Ordering::Relaxed)
                + dispatcher.host_queue_dropped,
            tcp_flows: self.tcp_flows.load(Ordering::Relaxed),
            tcp_rejected: self.tcp_rejected.load(Ordering::Relaxed) + dispatcher.rejected_tcp,
            tcp_dropped_capacity: self.tcp_dropped_capacity.load(Ordering::Relaxed),
            tcp_evicted: self.tcp_evicted.load(Ordering::Relaxed),
            tcp_acks_sent: self.tcp_acks_sent.load(Ordering::Relaxed),
            tcp_zero_window_acks: self.tcp_zero_window_acks.load(Ordering::Relaxed),
            tcp_window_update_acks: self.tcp_window_update_acks.load(Ordering::Relaxed),
            tcp_output_rejected: self.tcp_output_rejected.load(Ordering::Relaxed),
            tcp_upload_batches: self.tcp_upload_batches.load(Ordering::Relaxed),
            tcp_upload_bytes: self.tcp_upload_bytes.load(Ordering::Relaxed),
            tcp_upload_full: self.tcp_upload_full.load(Ordering::Relaxed),
            udp_dropped: self.udp_dropped.load(Ordering::Relaxed),
            udp_gate_dropped: self.udp_gate.get().map(|gate| gate.dropped()).unwrap_or(0),
            udp_forwarded: self.udp_forwarded.load(Ordering::Relaxed),
            udp_rejected: self.udp_rejected.load(Ordering::Relaxed) + dispatcher.rejected_udp,
            udp_dns_hijacked: self.udp_dns_hijacked.load(Ordering::Relaxed),
            icmp_echo_requests: self.icmp_echo_requests.load(Ordering::Relaxed),
            icmp_forwarded: self.icmp_forwarded.load(Ordering::Relaxed) + dispatcher.icmp_returned,
            icmp_dropped: self.icmp_dropped.load(Ordering::Relaxed)
                + dispatcher.rejected_icmp
                + dispatcher.icmp_write_errors
                + dispatcher.icmp_error_dropped,
            icmp_rate_limited: self.icmp_rate_limited.load(Ordering::Relaxed)
                + dispatcher.icmp_rate_limited,
            fragments_dropped: self.fragments_dropped.load(Ordering::Relaxed),
            fragment_sets_expired: self.fragment_sets_expired.load(Ordering::Relaxed),
            malformed_dropped: self.malformed_dropped.load(Ordering::Relaxed),
            fragments_reassembled: self.fragments_reassembled.load(Ordering::Relaxed),
            dispatcher_judged: dispatcher.judged,
            dispatcher_cache_hits: dispatcher.cache_hits,
            dispatcher_held: dispatcher.held,
            dispatcher_flow_forwarded: dispatcher.flow_forwarded,
            dispatcher_flow_returned: dispatcher.flow_returned,
            dispatcher_tombstone_dropped: dispatcher.tombstone_dropped,
            dispatcher_bypass_accepted: dispatcher.bypass_accepted,
            dispatcher_udp_returned: dispatcher.udp_returned,
            dispatcher_udp_unmapped: dispatcher.udp_unmapped,
            dispatcher_non_unicast_dropped: dispatcher.non_unicast_dropped,
            queue_count: self.queue_count.load(Ordering::Relaxed),
            ingress_batches: self.ingress_batches.load(Ordering::Relaxed),
            ingress_batch_packets: self.ingress_batch_packets.load(Ordering::Relaxed),
            ingress_batch_sizes: std::array::from_fn(|i| {
                self.ingress_batch_sizes[i].load(Ordering::Relaxed)
            }),
            memory_pressure: self.memory_pressure.load(Ordering::Relaxed),
            system_nat_sessions: self.system_nat_sessions.load(Ordering::Relaxed),
            dispatcher_udp_sessions,
            dispatcher_udp_state_estimate,
        }
    }
}

pub struct TunHandle {
    stats: Arc<StatsInner>,
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl TunHandle {
    pub fn stats(&self) -> TunStats {
        self.stats.snapshot()
    }

    pub async fn shutdown(self) {
        self.stop.store(true, Ordering::Relaxed);
        self.task.abort();
        let _ = self.task.await;
    }
}

/// Bridge -> stack message on a per-flow bounded channel
/// (capacity 8 x 16KiB): a fast upstream with a closed client
/// window blocks its own bridge read (upstream TCP
/// backpressure) instead of growing a shared inbound queue
/// without bound or stalling other flows.
enum FlowMsg {
    /// Upstream ready. Resume the pump only after the client's final ACK.
    Dialed(tokio::sync::oneshot::Sender<()>),
    Data(Vec<u8>),
    /// Upstream EOF: half-close towards the client (FIN).
    Eof,
    /// Dial/route failure: abort (RST).
    Abort,
}

// Bound both tiny-packet metadata and payload. A full upload
// channel backpressures this flow inside its TCP receive window.
const UPLOAD_BATCH_BYTES: usize = 64 * 1024;
const UPLOAD_BATCH_CHUNKS: usize = 64;
const UPLOAD_SLOTS: usize = 4;
type UploadBatch = Vec<TcpReadChunk>;

/// One consumer services all bridge readers. Arm before the final
/// readiness scan, so data published before arming is seen by the
/// scan, and the first publication after arming leaves a permit.
/// Control and upload-space notifications remain unconditional.
#[derive(Default)]
struct StackWake {
    armed: AtomicBool,
    signal: tokio::sync::Notify,
}

impl StackWake {
    fn arm(&self) {
        self.armed.swap(true, Ordering::AcqRel);
    }

    fn data_ready(&self) {
        if self.armed.swap(false, Ordering::AcqRel) {
            self.notify_one();
        }
    }

    fn notify_one(&self) {
        self.signal.notify_one();
    }

    async fn notified(&self) {
        self.signal.notified().await;
    }
}

/// Only transfer bytes for which the bridge has granted a slot.
/// A zero-length message is reserved for EOF, after the last byte.
fn queue_upload(
    engine: &mut TcpEngine,
    conn: ConnId,
    tx: &mpsc::Sender<UploadBatch>,
    budget: &mut TurnBudget,
    now_ms: u64,
    stats: &StatsInner,
) -> bool {
    // Cap the work even when the writer releases slots concurrently.
    for _ in 0..UPLOAD_SLOTS {
        if engine.read_ready_len(conn) == 0 || budget.exhausted() {
            break;
        }
        let slot = match tx.try_reserve() {
            Ok(slot) => slot,
            Err(mpsc::error::TrySendError::Full(_)) => {
                stats.tcp_upload_full.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        };
        let batch = if budget.remaining > UPLOAD_BATCH_BYTES {
            engine.read_whole_batch(conn, UPLOAD_BATCH_BYTES, UPLOAD_BATCH_CHUNKS, now_ms)
        } else {
            // An exact turn cut is part of the scheduling contract.
            engine.read_payload_batch(conn, budget.remaining, UPLOAD_BATCH_CHUNKS, now_ms)
        };
        debug_assert!(!batch.is_empty());
        let bytes = batch.iter().map(|chunk| chunk.len()).sum();
        budget.charge(bytes);
        slot.send(batch);
        stats.tcp_upload_batches.fetch_add(1, Ordering::Relaxed);
        stats
            .tcp_upload_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
    engine.peer_eof(conn) && tx.try_send(Vec::new()).is_ok()
}

/// A swap pairs with the writer's post-receive swap. If a release
/// raced ahead of arming, the second capacity read observes it.
fn upload_ready(tx: &mpsc::Sender<UploadBatch>, space_wanted: &AtomicBool) -> bool {
    if tx.is_closed() {
        return false;
    }
    if tx.capacity() == 0 {
        space_wanted.swap(true, Ordering::SeqCst);
    }
    tx.capacity() > 0
}

struct Flow {
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    to_bridge: mpsc::Sender<UploadBatch>,
    from_bridge: mpsc::Receiver<FlowMsg>,
    /// Bridge -> engine chunks, moved as-is: the previous
    /// byte queue copied every chunk in (`extend`) and
    /// back out into a slab buffer before the engine
    /// copied it into its transmit buffer.
    inbound: VecDeque<Vec<u8>>,
    inbound_len: usize,
    /// Consumed prefix of the front inbound chunk.
    inbound_off: usize,
    bridge_eof: bool,
    notified_eof: bool,
    /// Own-engine connection id.
    conn: ConnId,
    client_isn: u32,
    resume: Option<tokio::sync::oneshot::Sender<()>>,
    /// Device queue / engine index owning this flow
    /// (multi-queue flow hashing, batch 4).
    queue: usize,
    close_write_sent: bool,
    created: Instant,
    /// Handshake completed; half-open flows expire after the
    /// transitory timeout.
    established: bool,
}

/// TCP sniff stops judge_flow_inner with a pre-matched target and no
/// leaf. It may need a client read first. Local DNS also consumes the
/// client stream directly. Bypass fallback and plain unjudged targets
/// still go through dial_accepted, even without a leaf.
fn client_first(verdict: &FlowVerdict) -> bool {
    verdict.hijack_dns
        || (verdict.leaf.is_none()
            && !verdict.bypass
            && verdict
                .target
                .as_ref()
                .is_some_and(|target| target.meta.pre_match))
}

/// A replacement SYN needs its own bridge as well as its own TCP id.
/// Dropping the old channels cancels a pending dial or ACK wait. This
/// also covers two SYNs held in one batch during asynchronous judging.
fn retire_replaced_syn(
    key: FlowKey,
    isn: u32,
    tcp_engines: &mut [Option<TcpEngine>],
    flows: &mut HashMap<FlowKey, Flow>,
    index: &mut HashMap<FlowKey, usize>,
) {
    let Some(flow) = flows.get(&key) else { return };
    if flow.client_isn == isn || flow.established {
        return;
    }
    let Some(tcp) = tcp_engines[flow.queue].as_mut() else {
        return;
    };
    if tcp.state(flow.conn) == Some(TcpState::SynReceived) {
        tcp.forget(flow.conn);
        flows.remove(&key);
        index.remove(&key);
    }
}

/// Half-open (transitory) flow lifetime: sing-tun
/// `tcpTransitoryTimeout` (`flow_dispatch.go`). Flow-table
/// capacity itself is the engine profile's `flowCapacity`
/// (16384 full, `stack_go_profile.go`).
const TCP_TRANSITORY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4 * 60);

/// Per-turn byte budget for own-engine flow service in the
/// stack loop. One turn used to service every flow with no
/// bound (each up to ~1.25 MiB moved), so with many active
/// flows a single turn could monopolize the task and delay
/// ingress dispatch / ACK generation for everyone else.
/// Service now stops after this many bytes moved and the
/// loop immediately takes another turn (ingress is polled
/// between turns, biased first), starting from a rotating
/// cursor so the same flows do not always consume the
/// budget first. The first flow of a turn is always
/// serviced, so progress is guaranteed regardless of size.
const TURN_BYTE_BUDGET: usize = 8 * 1024 * 1024;
/// Per-turn cap on judged dispatcher outputs executed;
/// the remainder is stashed for the next turn instead of
/// executing an unbounded verdict burst in one turn.
const TURN_JUDGED_BUDGET: usize = 256;

struct TurnBudget {
    remaining: usize,
}

impl TurnBudget {
    fn new(bytes: usize) -> Self {
        TurnBudget { remaining: bytes }
    }
    fn charge(&mut self, bytes: usize) {
        self.remaining = self.remaining.saturating_sub(bytes);
    }
    fn exhausted(&self) -> bool {
        self.remaining == 0
    }
}

/// Rotate `keys` so service starts at `cursor` (wrapping);
/// returns the start offset used. The caller advances the
/// cursor by the number of flows actually serviced, which
/// round-robins the turn budget across flows.
fn service_order(keys: &mut [FlowKey], cursor: usize) -> usize {
    if keys.is_empty() {
        return 0;
    }
    let start = cursor % keys.len();
    keys.rotate_left(start);
    start
}

type FlowKey = ((IpAddr, u16), (IpAddr, u16));

/// Stack option (sing-tun `stack.go` NewStack names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackKind {
    Go,
    GVisor,
    System,
    Mixed,
}

impl StackKind {
    fn parse(stack: &str) -> Result<Self, String> {
        match stack {
            "" | "go" => Ok(StackKind::Go),
            "gvisor" => Ok(StackKind::GVisor),
            "system" => Ok(StackKind::System),
            "mixed" => Ok(StackKind::Mixed),
            other => Err(format!("unknown stack: {other}")),
        }
    }
    fn name(self) -> &'static str {
        match self {
            StackKind::Go => "go",
            StackKind::GVisor => "gvisor",
            StackKind::System => "system",
            StackKind::Mixed => "mixed",
        }
    }
    /// TCP terminates at the kernel listener (system/mixed).
    fn kernel_tcp(self) -> bool {
        matches!(self, StackKind::System | StackKind::Mixed)
    }
    /// Accepted ICMP echo is answered locally instead of
    /// forwarded (system/mixed rewriteEchoReply, gVisor ICMP
    /// forwarder); the go stack forwards via the ping port
    /// for direct leaves and drops for proxy leaves.
    fn local_echo_reply(self) -> bool {
        !matches!(self, StackKind::Go)
    }
}

/// Judged verdict waiting for the kernel listener accept
/// (system/mixed): keyed by (is_v6, NAT port).
struct PendingSystemFlow {
    verdict: Option<FlowVerdict>,
    hijack_dns: bool,
    created: Instant,
}

#[derive(Default)]
struct SystemNatState {
    nat4: TcpNat,
    nat6: TcpNat,
    pending: HashMap<(bool, u16), PendingSystemFlow>,
}

impl SystemNatState {
    fn nat(&mut self, v6: bool) -> &mut TcpNat {
        if v6 {
            &mut self.nat6
        } else {
            &mut self.nat4
        }
    }
    fn sessions(&self) -> usize {
        self.nat4.len() + self.nat6.len()
    }
}

/// Live system/mixed runtime: interface/next addresses,
/// kernel listener ports, shared NAT + pending verdicts
/// (the accept tasks share it with the stack loop).
struct SystemRuntime {
    addresses: SystemAddresses,
    port4: u16,
    port6: u16,
    state: Arc<std::sync::Mutex<SystemNatState>>,
}

impl SystemRuntime {
    fn listener_port(&self, v6: bool) -> u16 {
        if v6 {
            self.port6
        } else {
            self.port4
        }
    }
}

/// Everything stack-specific the packet path needs.
struct StackRuntime {
    kind: StackKind,
    system: Option<SystemRuntime>,
    /// `loopback_address` hairpin destinations (all stacks:
    /// go handleLoopbackHairpin, system/gVisor rewrite).
    loopback: Vec<IpAddr>,
}

impl StackRuntime {
    /// Forward one accepted TCP packet through the system
    /// NAT: rewrite to next:nat -> interface:listener and
    /// write back to the TUN for kernel termination.
    /// Returns false when the packet must drop (no address
    /// pair for its family, NAT exhaustion — upstream
    /// processIPv4TCP errors and does not write back).
    fn system_forward(
        &self,
        mut packet: Vec<u8>,
        parsed: &netstack::stack::ParsedPacket,
        verdict: Option<FlowVerdict>,
        hijack_dns: bool,
        host_txs: &[mpsc::Sender<Vec<u8>>],
        stats: &Arc<StatsInner>,
    ) -> bool {
        let Some(system) = &self.system else {
            return false;
        };
        let payload = &packet[parsed.payload_offset.min(packet.len())..];
        if payload.len() < 20 {
            return false;
        }
        let src = (parsed.src, u16::from_be_bytes([payload[0], payload[1]]));
        let dst = (parsed.dst, u16::from_be_bytes([payload[2], payload[3]]));
        let flags = payload[13];
        let v6 = parsed.dst.is_ipv6();
        let Some((interface, next)) = system.addresses.pair(parsed.dst) else {
            return false;
        };
        let listener_port = system.listener_port(v6);
        if listener_port == 0 {
            return false;
        }
        let nat_port = {
            let mut state = system.state.lock().unwrap();
            let Some(nat_port) = state.nat(v6).lookup(src, dst, flags, Instant::now()) else {
                return false;
            };
            if verdict.is_some() {
                state
                    .pending
                    .entry((v6, nat_port))
                    .or_insert(PendingSystemFlow {
                        verdict,
                        hijack_dns,
                        created: Instant::now(),
                    });
            }
            stats
                .system_nat_sessions
                .store(state.sessions() as u64, Ordering::Relaxed);
            nat_port
        };
        if !rewrite_tcp(
            &mut packet,
            parsed.payload_offset,
            next,
            Some(nat_port),
            interface,
            Some(listener_port),
        ) {
            return false;
        }
        send_egress(host_txs, packet, stats);
        true
    }
}

/// Queue index for a packet: symmetric flow hash over the
/// 4-tuple (sing-tun per-queue engines; a flow and its
/// replies always land on the same engine). Non-TCP/UDP
/// packets hash on addresses + protocol.
fn queue_for_packet(packet: &[u8], queues: usize) -> usize {
    if queues <= 1 {
        return 0;
    }
    let Some(parsed) = parse_ip(packet) else {
        return 0;
    };
    let payload = &packet[parsed.payload_offset.min(packet.len())..];
    let (src_port, dst_port) =
        if matches!(parsed.protocol, PROTO_TCP | PROTO_UDP) && payload.len() >= 4 {
            (
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
            )
        } else {
            (0, 0)
        };
    (flow_hash(parsed.src, src_port, parsed.dst, dst_port, parsed.protocol) % queues as u64)
        as usize
}

/// Send one egress packet on its flow's queue.
fn send_egress(
    host_txs: &[mpsc::Sender<Vec<u8>>],
    packet: Vec<u8>,
    stats: &Arc<StatsInner>,
) -> bool {
    if packet.is_empty() {
        return false;
    }
    if parse_ip(&packet).is_some_and(|parsed| {
        (parsed.protocol == PROTO_ICMPV4 || parsed.protocol == PROTO_ICMPV6)
            && !stats.icmp_limiter.lock().unwrap().allow(Instant::now())
    }) {
        stats.icmp_rate_limited.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let queue = queue_for_packet(&packet, host_txs.len());
    if host_txs[queue].try_send(packet).is_ok() {
        stats.packets_out.fetch_add(1, Ordering::Relaxed);
        true
    } else {
        stats.egress_dropped.fetch_add(1, Ordering::Relaxed);
        false
    }
}

fn drain_engine(
    tcp_engine: &mut Option<TcpEngine>,
    host_tx: &mpsc::Sender<Vec<u8>>,
    stats: &Arc<StatsInner>,
) {
    if let Some(engine) = tcp_engine.as_mut() {
        // Other senders (DNS/UDP) share this channel. A capacity
        // snapshot alone cannot guarantee that a drained ACK fits.
        if engine.output_len() > 0 {
            let count = engine.output_len().min(host_tx.capacity());
            if host_tx.is_closed() {
                // A permanently lost receiver cannot grant capacity.
                // Count these frames and avoid polling a closed sender.
                let dropped = engine.take_output().len();
                stats
                    .egress_dropped
                    .fetch_add(dropped as u64, Ordering::Relaxed);
            } else if count > 0 {
                if let Ok(slots) = host_tx.try_reserve_many(count) {
                    let mut packets = engine.take_output_up_to(count);
                    stats
                        .packets_out
                        .fetch_add(packets.len() as u64, Ordering::Relaxed);
                    for (slot, packet) in slots.zip(packets.drain(..)) {
                        slot.send(packet);
                    }
                    engine.recycle_output_slots(packets);
                }
            }
        }
        let _ = engine.take_events();
    }
}

/// Hand one packet to the TCP stack (own engine of its
/// hashed queue).
fn stack_ingress(
    tcp_engines: &mut [Option<TcpEngine>],
    packet: Vec<u8>,
    now_ms: u64,
    host_txs: &[mpsc::Sender<Vec<u8>>],
    stats: &Arc<StatsInner>,
) {
    let queue = queue_for_packet(&packet, tcp_engines.len());
    // System/mixed terminate TCP in the kernel; no engine.
    if let Some(engine) = tcp_engines[queue].as_mut() {
        let parsed = parse_ip(&packet);
        match parsed.as_ref().map(|p| p.protocol) {
            Some(PROTO_TCP) => engine.input_owned(packet, now_ms),
            Some(PROTO_ICMPV4) | Some(PROTO_ICMPV6) => {
                let parsed = parsed.unwrap();
                let payload = &packet[parsed.payload_offset.min(packet.len())..];
                let echo = matches!(
                    (parsed.protocol, payload.first()),
                    (PROTO_ICMPV4, Some(8)) | (PROTO_ICMPV6, Some(128))
                );
                if echo {
                    // Local-stack echo (tun/hijack address).
                    let reply = build_icmp_echo_reply(&packet);
                    send_egress(host_txs, reply, stats);
                } else {
                    engine.input_icmp(&packet, now_ms);
                }
            }
            _ => {}
        }
        drain_engine(&mut tcp_engines[queue], &host_txs[queue], stats);
    }
}

/// Dial the upstream for one accepted TCP flow (pre-match
/// verdict handoff, hijack-dns stream, or plain dial). `None` is a dial failure, already logged;
/// the caller aborts/resets the client side. Shared by the
/// userspace-stack bridge and the system-stack accept loop
/// (sing-tun handler.NewConnectionEx).
#[allow(clippy::too_many_arguments)]
async fn dial_upstream(
    engine: &Arc<dyn DialContext>,
    tag: &str,
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    hijack_dns: bool,
    verdict: Option<FlowVerdict>,
) -> Option<common::BoxStream> {
    let explicit_hijack = verdict.as_ref().is_some_and(|v| v.hijack_dns);
    // Pre-match handoff: the judged target/leaf are reused so
    // the L4 dial does not re-walk rules or re-pick a group
    // member. Without a verdict (legacy path) route normally.
    let (leaf, matched_rule, groups) = match &verdict {
        Some(verdict) => (
            verdict.leaf.clone(),
            verdict.matched_rule,
            verdict.groups.clone(),
        ),
        None => (None, None, Vec::new()),
    };
    let target = match verdict.and_then(|verdict| verdict.target) {
        Some(target) => target,
        None => Target {
            host: dst.0.to_string(),
            port: dst.1,
            network: "tcp".into(),
            inbound: tag.to_string(),
            meta: common::TargetMeta {
                source_ip: Some(src.0),
                source_port: Some(src.1),
                // protocol/tun/inbound.go JudgeFlow: TCP to a DNS
                // hijack address / port 53 is marked ProtocolDNS so
                // protocol:dns rules match without stream sniffing.
                protocol: (hijack_dns || dst.1 == 53).then(|| "dns".to_string()),
                ..Default::default()
            },
        },
    };
    // Reuse an explicit pre-match action even if routing state changes
    // between SYN and accept. A synthetic address by itself only labels DNS.
    let serve_dns = explicit_hijack
        || (hijack_dns && matches!(engine.route(&target), Ok(RouteDecision::HijackDns)));
    let upstream: common::BoxStream = if serve_dns {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let engine2 = engine.clone();
        let tag2 = tag.to_string();
        runtime::spawn_scoped(async move {
            if let Err(error) = engine2
                .handle_hijack_dns_for_flow(Box::pin(server_side), &target)
                .await
            {
                engine2.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "tun", &tag2),
                    format!("tun[{tag2}] hijack-dns tcp failed: {error}"),
                );
            }
        });
        Box::pin(client_side)
    } else {
        match engine
            .dial_accepted(&target, leaf.as_deref(), matched_rule, &groups)
            .await
        {
            Ok(stream) => stream,
            Err(error) => {
                engine.log_tagged(
                    common::LogLevel::Warn,
                    &common::instance_log_tag("inbound", "tun", tag),
                    format!(
                        "tun[{tag}] tcp dial {}:{} failed: {error}",
                        target.host, target.port
                    ),
                );
                return None;
            }
        }
    };
    Some(upstream)
}

#[allow(clippy::too_many_arguments)]
async fn bridge_flow(
    engine: Arc<dyn DialContext>,
    tag: String,
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    from_stack: mpsc::Receiver<UploadBatch>,
    to_stack: mpsc::Sender<FlowMsg>,
    wake: Arc<StackWake>,
    space_wanted: Arc<AtomicBool>,
    hijack_dns: bool,
    verdict: Option<FlowVerdict>,
    defer_syn: bool,
) {
    let upstream = tokio::select! {
        biased;
        _ = to_stack.closed() => return,
        result = dial_upstream(&engine, &tag, src, dst, hijack_dns, verdict) => result,
    };
    let Some(upstream) = upstream else {
        let _ = to_stack.send(FlowMsg::Abort).await;
        wake.notify_one();
        return;
    };
    if defer_syn {
        let (resume, established) = tokio::sync::oneshot::channel();
        if to_stack.send(FlowMsg::Dialed(resume)).await.is_err() {
            return;
        }
        wake.notify_one();
        if established.await.is_err() {
            return;
        }
    }
    bridge_pump(upstream, from_stack, to_stack, wake, space_wanted).await;
}

/// Pump one accepted flow between the stack channels and
/// the upstream stream with the two directions decoupled:
/// stack -> upstream runs in its own task, upstream ->
/// stack in this one. The previous single `select!` loop
/// awaited `write_all` / channel `send` inside its
/// branches, so a blocked upstream write (peer window
/// closed) stopped upstream reads, and a full stack channel
/// (client window closed) stopped stack -> upstream
/// forwarding — half-duplex head-of-line blocking in both
/// directions. Now each direction only ever waits on its
/// own sink.
///
/// Half-close: upstream EOF sends `FlowMsg::Eof` (FIN to
/// the client) but the writer keeps forwarding client data
/// until the stack signals EOF (empty batch) or the flow
/// is removed (channel closed); a writer error aborts the
/// flow (RST) instead of silently dropping client data.
async fn bridge_pump(
    upstream: common::BoxStream,
    mut from_stack: mpsc::Receiver<UploadBatch>,
    to_stack: mpsc::Sender<FlowMsg>,
    wake: Arc<StackWake>,
    space_wanted: Arc<AtomicBool>,
) {
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    {
        let to_stack = to_stack.clone();
        let wake = wake.clone();
        runtime::spawn_scoped(async move {
            loop {
                let chunk = from_stack.recv().await;
                // Every released batch slot participates in the wake
                // protocol. The stack rechecks capacity after arming.
                if space_wanted.swap(false, Ordering::SeqCst) {
                    wake.notify_one();
                }
                match chunk {
                    Some(batch) if !batch.is_empty() => {
                        // Most uplink bursts fit the fixed 64-slice
                        // limit. Use the same write loop even if a caller
                        // supplies a longer vector, without dropping a tail.
                        let mut storage = [std::io::IoSlice::new(&[]); UPLOAD_BATCH_CHUNKS];
                        let mut chunks = batch.chunks(UPLOAD_BATCH_CHUNKS);
                        let mut write_failed = false;
                        'batches: for group in &mut chunks {
                            for (slot, chunk) in storage.iter_mut().zip(group) {
                                *slot = std::io::IoSlice::new(chunk);
                            }
                            let mut slices = &mut storage[..group.len()];
                            while !slices.is_empty() {
                                match upstream_write.write_vectored(slices).await {
                                    Ok(0) => {
                                        write_failed = true;
                                        break 'batches;
                                    }
                                    Ok(n) => std::io::IoSlice::advance_slices(&mut slices, n),
                                    Err(_) => {
                                        write_failed = true;
                                        break 'batches;
                                    }
                                }
                            }
                        }
                        if write_failed {
                            // Do not let a blocked download queue keep
                            // granting upload credit to a failed writer.
                            drop(from_stack);
                            wake.notify_one();
                            let _ = to_stack.send(FlowMsg::Abort).await;
                            wake.notify_one();
                            return;
                        }
                    }
                    _ => break,
                }
            }
            let _ = upstream_write.shutdown().await;
        });
    }
    const READ_SIZE: usize = 64 * 1024;
    let mut buf = Vec::with_capacity(READ_SIZE);
    loop {
        buf.clear();
        match upstream_read.read_buf(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                // Hand off a nearly full read directly. Compact small
                // responses so the bounded queue does not pin 64 KiB
                // per tiny chunk through a slow peer or retransmit.
                let data = if buf.capacity() - n <= n / 8 {
                    std::mem::replace(&mut buf, Vec::with_capacity(READ_SIZE))
                } else {
                    buf.to_vec()
                };
                if to_stack.send(FlowMsg::Data(data)).await.is_err() {
                    return;
                }
                wake.data_ready();
            }
        }
    }
    let _ = to_stack.send(FlowMsg::Eof).await;
    wake.notify_one();
}

/// System/mixed accept loop (sing-tun `System.acceptLoop`):
/// the accepted kernel socket's remote port is the NAT port;
/// look the session back up, mark it established, and hand
/// the socket to the router with the original source and
/// destination. Unknown sessions are closed.
async fn system_accept_loop(
    engine: Arc<dyn DialContext>,
    tag: String,
    listener: tokio::net::TcpListener,
    v6: bool,
    state: Arc<std::sync::Mutex<SystemNatState>>,
) {
    loop {
        let (stream, remote) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => return,
        };
        let nat_port = remote.port();
        let session = {
            let mut state = state.lock().unwrap();
            let session = state.nat(v6).lookup_back(nat_port, 0);
            if session.is_some() {
                state.nat(v6).mark_established(nat_port);
            }
            let pending = state.pending.remove(&(v6, nat_port));
            session.map(|tuple| (tuple, pending))
        };
        let Some(((src, dst), pending)) = session else {
            engine.log_tagged_lazy(
                common::LogLevel::Debug,
                &common::instance_log_tag("inbound", "tun", &tag),
                &|| format!("tun[{tag}] system stack: unknown session with port {nat_port}"),
            );
            continue;
        };
        // Keepalive idle 2h / interval 75s / count 9
        // (stack_system.go ListenConfig KeepAliveConfig).
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let fd = stream.as_raw_fd();
            for (opt, value) in [
                (libc::SO_KEEPALIVE, 1),
                #[cfg(target_vendor = "apple")]
                (libc::TCP_KEEPALIVE, 2 * 3600),
                #[cfg(not(target_vendor = "apple"))]
                (libc::TCP_KEEPIDLE, 2 * 3600),
                (libc::TCP_KEEPINTVL, 75),
                (libc::TCP_KEEPCNT, 9),
            ] {
                // SAFETY: fd is the owned accepted socket.
                unsafe {
                    libc::setsockopt(
                        fd,
                        if opt == libc::SO_KEEPALIVE {
                            libc::SOL_SOCKET
                        } else {
                            libc::IPPROTO_TCP
                        },
                        opt,
                        &value as *const i32 as *const libc::c_void,
                        std::mem::size_of::<i32>() as libc::socklen_t,
                    );
                }
            }
        }
        let (verdict, hijack_dns) = match pending {
            Some(pending) => (pending.verdict, pending.hijack_dns),
            None => (None, false),
        };
        let engine = engine.clone();
        let tag = tag.clone();
        runtime::spawn_scoped(async move {
            let mut stream: common::BoxStream = Box::pin(stream);
            match dial_upstream(&engine, &tag, src, dst, hijack_dns, verdict).await {
                Some(mut upstream) => {
                    let _ = common::relay_bidirectional(&mut stream, &mut upstream).await;
                }
                None => {
                    let _ = stream.shutdown().await;
                }
            }
        });
    }
}

/// Expire system NAT sessions / stale pending verdicts and
/// prune the flow index to live sessions.
fn sweep_system(
    stack_runtime: &StackRuntime,
    flow_index: &mut HashMap<FlowKey, usize>,
    stats: &Arc<StatsInner>,
) {
    let Some(system) = &stack_runtime.system else {
        return;
    };
    let now = Instant::now();
    let mut state = system.state.lock().unwrap();
    state.nat4.sweep(now);
    state.nat6.sweep(now);
    state
        .pending
        .retain(|_, pending| now.duration_since(pending.created) < TCP_TRANSITORY_TIMEOUT);
    flow_index.retain(|(src, dst), _| {
        if dst.0.is_ipv6() {
            state.nat6.contains(*src, *dst)
        } else {
            state.nat4.contains(*src, *dst)
        }
    });
    stats
        .system_nat_sessions
        .store(state.sessions() as u64, Ordering::Relaxed);
}

/// Keep the tail of a burst locally when the byte budget or memory
/// pressure cuts a turn short. Only the first frame can await a wake.
struct DeviceInput {
    single: mpsc::Receiver<Vec<u8>>,
    bursts: Option<common::inbound::BurstRx>,
    current: std::vec::IntoIter<Vec<u8>>,
}
impl DeviceInput {
    fn new(single: mpsc::Receiver<Vec<u8>>, bursts: Option<common::inbound::BurstRx>) -> Self {
        Self {
            single,
            bursts,
            current: Vec::new().into_iter(),
        }
    }
    fn queued(&self) -> bool {
        match &self.bursts {
            Some(rx) => self.current.len() != 0 || !rx.is_empty(),
            None => !self.single.is_empty(),
        }
    }
    /// Reserve one bounded receive for a run of single-frame channel
    /// messages. A maximum-size IPv6 frame is 40 + 65535 bytes. Limit
    /// the first drain even when hosts provide jumbo IP packets.
    async fn begin_batch(&mut self, out: &mut Vec<Vec<u8>>, limit: usize, bytes: usize) -> usize {
        if self.bursts.is_some() {
            if let Some(packet) = self.recv().await {
                out.push(packet);
                return 1;
            }
            return 0;
        }
        let count = limit.min(bytes.div_ceil(65535 + 40).max(1));
        self.single.recv_many(out, count).await
    }
    async fn recv(&mut self) -> Option<Vec<u8>> {
        let Some(rx) = &mut self.bursts else {
            return self.single.recv().await;
        };
        loop {
            if let Some(packet) = self.current.next() {
                return Some(packet);
            }
            self.current = rx.recv().await?.into_iter();
        }
    }
    fn try_recv(&mut self) -> Result<Vec<u8>, mpsc::error::TryRecvError> {
        let Some(rx) = &mut self.bursts else {
            return self.single.try_recv();
        };
        loop {
            if let Some(packet) = self.current.next() {
                return Ok(packet);
            }
            self.current = rx.try_recv()?.into_iter();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stack(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: TunOptions,
    channel: PacketChannel,
    stats: Arc<StatsInner>,
    stop: Arc<AtomicBool>,
    stack_runtime: StackRuntime,
    system_listeners: Vec<(bool, tokio::net::TcpListener)>,
    bursts: Option<common::inbound::BurstRx>,
) {
    let PacketChannel {
        tx: host_tx,
        rx: host_rx,
        extra_queues,
        memory_pressure: pressure_source,
        // Held for the stack task's lifetime: dropping it runs
        // platform teardown (Linux route/rule cleanup) when the
        // task ends or is aborted on shutdown.
        close_guard: _close_guard,
    } = channel;
    // Multi-queue (sing-tun stack_go_io_linux.go): one engine
    // per device queue, flows hashed across them. Ingress
    // from every queue merges into one batch channel (the
    // kernel already steered by flow; hashing here keeps a
    // flow on one engine even when a queue delivers a packet
    // the kernel steered elsewhere — sing-tun's inject
    // handover). Egress leaves on the flow's queue.
    let mut host_txs = vec![host_tx];
    let mut queue_rxs = vec![host_rx];
    for queue in extra_queues {
        host_txs.push(queue.tx);
        queue_rxs.push(queue.rx);
    }
    let queue_count = host_txs.len();
    stats
        .queue_count
        .store(queue_count as u64, Ordering::Relaxed);
    // Single queue (Android VpnService / host fd / desktop
    // TUN without multi_queue): the stack selects on the
    // queue channel directly. The merge channel + forwarder
    // task per queue was an extra channel hop and wakeup
    // for every packet on the common path. Multi-queue
    // still merges through forwarder tasks.
    let single_rx = if queue_count == 1 {
        queue_rxs.pop().expect("one queue")
    } else {
        let (ingress_tx, ingress_rx) = mpsc::channel::<Vec<u8>>(4096);
        for mut queue_rx in queue_rxs {
            let ingress_tx = ingress_tx.clone();
            runtime::spawn_scoped(async move {
                // Exit when the stack task goes away even if
                // the queue is idle, so the queue rx drops
                // and the fd pump reader sees its channel
                // close (stop/reload must not leak the
                // interface).
                loop {
                    tokio::select! {
                        packet = queue_rx.recv() => {
                            let Some(packet) = packet else { break };
                            if ingress_tx.send(packet).await.is_err() {
                                break;
                            }
                        }
                        () = ingress_tx.closed() => break,
                    }
                }
            });
        }
        drop(ingress_tx);
        ingress_rx
    };
    let mut ingress_rx = DeviceInput::new(single_rx, bursts);
    // Buffer profile (sing-tun stack_go_profile.go): no
    // sing-box config surface selects it upstream
    // (StackOptions.BufferProfile is unset by
    // protocol/tun/inbound.go), so the platform default
    // applies — compact on iOS, full elsewhere. Its values
    // drive the ingress batch size, slab low-water mark and
    // idle buffer release below, and each engine's receive/
    // transmit/flow capacities.
    let profile = if stack_runtime.kind == StackKind::GVisor {
        BufferProfile::GVisor
    } else {
        BufferProfile::platform_default()
    };
    let profile_params = profile.params();
    let mut slab = SlabPool::new(profile_params.slab_pool_low_water);
    let mut batch_buffers: Vec<Vec<u8>> = Vec::new();
    let mut current_pressure = MemoryPressure::None;
    let mut last_ingress = Instant::now();
    let mtu = options.effective_mtu().min(65535) as usize;
    let hijack_addrs = options.dns_hijack_addresses();
    let local_addrs: Vec<IpAddr> = options
        .address
        .iter()
        .filter_map(|prefix| prefix.split_once('/'))
        .filter_map(|(addr, _)| addr.parse().ok())
        .collect();
    // option/tun.go: udp_timeout default 5m (constant.UDPTimeout),
    // udp_mapping/udp_filtering default endpoint_independent.
    let udp_timeout = options.effective_udp_timeout();
    let udp_mapping = adapter::NatBehavior::parse(&options.udp_mapping);
    let udp_filtering = adapter::NatBehavior::parse(&options.udp_filtering);
    let udp_nat_max = options.udp_nat_max;
    // Flow dispatcher in front of the stack (sing-tun
    // flow_dispatch.go): verdict cache/tombstone/NAT for
    // pre-match flow forwarding; accepted flows terminate in
    // the own TCP engine below.
    let dispatcher = FlowDispatcher::with_icmp_limiter(
        DispatcherConfig {
            mtu: mtu as u32,
            udp_timeout,
            udp_mapping,
            udp_filtering,
            icmp_timeout: std::time::Duration::from_secs(60),
            udp_nat_max,
            forward_multicast: false,
            broadcast_addr: options.address.iter().find_map(|prefix| {
                let (addr, bits) = prefix.split_once('/')?;
                let (Ok(IpAddr::V4(v4)), Ok(bits)) = (addr.parse::<IpAddr>(), bits.parse::<u32>())
                else {
                    return None;
                };
                if bits > 32 {
                    return None;
                }
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                Some(std::net::Ipv4Addr::from((u32::from(v4) & mask) | !mask))
            }),
        },
        host_txs[0].clone(),
        stats.icmp_limiter.clone(),
    );
    *stats.dispatcher.lock().unwrap() = Some(Arc::downgrade(&dispatcher));
    let (judged_tx, mut judged_rx) = mpsc::channel::<Vec<DispatchOutput>>(1024);
    let own_engine = !stack_runtime.kind.kernel_tcp();
    engine.log_tagged(
        common::LogLevel::Info,
        &common::instance_log_tag("inbound", "tun", &tag),
        format!(
            "tun[{tag}] stack: {}, tcp engine: {}, {queue_count} queue(s), profile {profile:?}",
            stack_runtime.kind.name(),
            if stack_runtime.kind.kernel_tcp() {
                "kernel (system NAT listener)"
            } else {
                "own"
            },
        ),
    );
    if let Some(system) = &stack_runtime.system {
        for (v6, listener) in system_listeners {
            runtime::spawn_scoped(system_accept_loop(
                engine.clone(),
                tag.clone(),
                listener,
                v6,
                system.state.clone(),
            ));
        }
    }
    // One engine per queue (sing-tun goEngine per platform
    // IO); system/mixed run no engine (kernel TCP).
    let mut tcp_engines: Vec<Option<TcpEngine>> = (0..queue_count)
        .map(|_| {
            own_engine.then(|| {
                let mut tcp = TcpEngine::new(TcpEngineConfig {
                    mtu,
                    profile,
                    ..Default::default()
                });
                if stack_runtime.kind == StackKind::Go {
                    tcp.enable_burst_acks();
                }
                tcp
            })
        })
        .collect();
    let mut own_flows: HashMap<FlowKey, Flow> = HashMap::new();
    let mut last_engine_stats = vec![netstack::tcp_engine::TcpEngineStats::default(); queue_count];
    let mut flow_index: HashMap<FlowKey, usize> = HashMap::new();
    let mut fragments = FragmentCache::with_max_sets(profile_params.reassembly_entries);
    let mut last_sweep = Instant::now();
    let wake = Arc::new(StackWake::default());
    // Shared wake: released capacity causes a fresh scan of all flows.
    let space_wanted = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    // Turn-budget round-robin cursor over own_flows keys,
    // and judged outputs deferred by the per-turn cap.
    let mut service_cursor = 0usize;
    let mut judged_pending: Vec<DispatchOutput> = Vec::new();
    let mut keys = Vec::new();

    while !stop.load(Ordering::Relaxed) {
        let elapsed = started.elapsed();
        let now_ms = elapsed.as_millis() as u64;
        for tcp in tcp_engines.iter_mut().flatten() {
            tcp.set_pacing_clock(elapsed);
        }
        let mut service_deferred = false;
        {
            // Own-engine service: bridge <-> engine per flow,
            // each flow on its hashed queue's engine, under
            // a per-turn byte budget with a rotating start
            // (see TURN_BYTE_BUDGET). Flows deferred by the
            // budget keep the loop hot for the next turn.
            keys.clear();
            keys.extend(own_flows.keys().copied());
            let service_start = service_order(&mut keys, service_cursor);
            let mut budget = TurnBudget::new(TURN_BYTE_BUDGET);
            let mut serviced = 0usize;
            for &key in &keys {
                if serviced > 0 && budget.exhausted() {
                    service_deferred = true;
                    break;
                }
                serviced += 1;
                let Some(flow) = own_flows.get_mut(&key) else {
                    continue;
                };
                let Some(engine_tcp) = tcp_engines[flow.queue].as_mut() else {
                    continue;
                };
                let conn = flow.conn;
                let mut abort = !flow.notified_eof && flow.to_bridge.is_closed();
                // Backpressure: do not drain the bridge channel
                // into an unbounded inbound queue while the
                // engine transmit buffer / peer window is full.
                for _ in 0..16 {
                    if flow.inbound_len >= 256 * 1024 {
                        break;
                    }
                    match flow.from_bridge.try_recv() {
                        Ok(FlowMsg::Dialed(resume)) => {
                            engine_tcp.confirm_syn(conn, now_ms);
                            flow.resume = Some(resume);
                        }
                        Ok(FlowMsg::Data(data)) => {
                            budget.charge(data.len());
                            flow.inbound_len += data.len();
                            flow.inbound.push_back(data);
                        }
                        Ok(FlowMsg::Eof) => flow.bridge_eof = true,
                        Ok(FlowMsg::Abort) => {
                            abort = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if abort {
                    if engine_tcp.is_reset(conn) {
                        engine_tcp.forget(conn);
                    } else {
                        engine_tcp.abort(conn, now_ms);
                    }
                    if let Some(flow) = own_flows.remove(&key) {
                        flow_index.remove(&(flow.src, flow.dst));
                    }
                    continue;
                }
                if !flow.established && engine_tcp.is_established(conn) {
                    flow.established = true;
                    if let Some(resume) = flow.resume.take() {
                        let _ = resume.send(());
                    }
                }
                if !flow.established && engine_tcp.state(conn) == Some(TcpState::SynReceived) {
                    continue;
                }
                // Give full bridge chunks to retransmit storage. Retain
                // a partial head until enough transmit space opens.
                while flow.inbound_len > 0 {
                    let space = engine_tcp.write_space(conn);
                    if space == 0 {
                        break;
                    }
                    if flow.inbound_off == 0
                        && flow
                            .inbound
                            .front()
                            .is_some_and(|v| v.len() <= space.min(256 * 1024))
                    {
                        let data = flow.inbound.pop_front().expect("checked front");
                        let n = data.len();
                        if let Err(data) = engine_tcp.write_owned(conn, data, now_ms) {
                            flow.inbound.push_front(data);
                            break;
                        }
                        budget.charge(n);
                        flow.inbound_len -= n;
                        continue;
                    }
                    let (accepted, short) = {
                        let front = flow.inbound.front().expect("inbound_len > 0");
                        let available = front.len() - flow.inbound_off;
                        let take = available.min(space).min(256 * 1024);
                        budget.charge(take);
                        let accepted = engine_tcp.write(
                            conn,
                            &front[flow.inbound_off..flow.inbound_off + take],
                            now_ms,
                        );
                        (accepted, accepted < take)
                    };
                    flow.inbound_off += accepted;
                    flow.inbound_len -= accepted;
                    if flow
                        .inbound
                        .front()
                        .is_some_and(|front| flow.inbound_off >= front.len())
                    {
                        flow.inbound.pop_front();
                        flow.inbound_off = 0;
                    }
                    if short {
                        break;
                    }
                }
                if flow.bridge_eof && flow.inbound_len == 0 && !flow.close_write_sent {
                    engine_tcp.close_write(conn, now_ms);
                    flow.close_write_sent = true;
                }
                if !flow.notified_eof {
                    flow.notified_eof = queue_upload(
                        engine_tcp,
                        conn,
                        &flow.to_bridge,
                        &mut budget,
                        now_ms,
                        &stats,
                    );
                }
                let dead = engine_tcp.state(conn).is_none()
                    || engine_tcp.is_reset(conn)
                    || (engine_tcp.state(conn) == Some(TcpState::Closed) && flow.notified_eof);
                if dead {
                    engine_tcp.forget(conn);
                    if let Some(flow) = own_flows.remove(&key) {
                        flow_index.remove(&(flow.src, flow.dst));
                    }
                }
            }
            service_cursor = service_start + serviced;
            let queued = ingress_rx.queued();
            for queue in 0..queue_count {
                if let Some(engine_tcp) = tcp_engines[queue].as_mut() {
                    engine_tcp.poll_with_ingress(now_ms, queued);
                    stats.merge_tcp(&mut last_engine_stats[queue], engine_tcp.stats());
                }
                drain_engine(&mut tcp_engines[queue], &host_txs[queue], &stats);
            }
            if last_sweep.elapsed() >= std::time::Duration::from_secs(1) {
                last_sweep = Instant::now();
                let expired: Vec<FlowKey> = own_flows
                    .iter()
                    .filter(|(_, flow)| {
                        !flow.established && flow.created.elapsed() >= TCP_TRANSITORY_TIMEOUT
                    })
                    .map(|(key, _)| *key)
                    .collect();
                for key in expired {
                    if let Some(flow) = own_flows.remove(&key) {
                        if let Some(engine_tcp) = tcp_engines[flow.queue].as_mut() {
                            engine_tcp.abort(flow.conn, now_ms);
                        }
                        flow_index.remove(&(flow.src, flow.dst));
                        stats.tcp_evicted.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let expired = fragments.sweep();
                stats
                    .fragment_sets_expired
                    .store(fragments.expired, Ordering::Relaxed);
                for first in expired {
                    let reply = build_icmp_fragment_time_exceeded(&first);
                    if !reply.is_empty() {
                        send_egress(&host_txs, reply, &stats);
                    }
                }
                dispatcher.sweep();
                sweep_system(&stack_runtime, &mut flow_index, &stats);
                if dispatcher.take_exhausted_log() {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("inbound", "tun", &tag),
                        format!("tun[{tag}] port selector range exhausted, rejecting flow"),
                    );
                }
                for queue in 0..queue_count {
                    drain_engine(&mut tcp_engines[queue], &host_txs[queue], &stats);
                }
                // Host memory pressure (oom-killer service
                // state): Warning caps receive growth,
                // Critical shrinks to the profile base and
                // drops pooled buffers (sing-tun stack.go /
                // stack_go_ring.go semantics).
                let pressure = pressure_source
                    .as_ref()
                    .map(|source| MemoryPressure::from_u8(source.load(Ordering::Relaxed)))
                    .unwrap_or_default();
                if pressure != current_pressure {
                    current_pressure = pressure;
                    stats
                        .memory_pressure
                        .store(pressure.as_u8() as u64, Ordering::Relaxed);
                    for engine_tcp in tcp_engines.iter_mut().flatten() {
                        engine_tcp.set_memory_pressure(pressure);
                    }
                    slab.trim_idle(pressure != MemoryPressure::None);
                    engine.log_tagged(
                        common::LogLevel::Info,
                        &common::instance_log_tag("inbound", "tun", &tag),
                        format!("tun[{tag}] memory pressure: {pressure:?}"),
                    );
                }
                // Idle buffer release (profile readBufferIdle):
                // a burst must not pin its peak footprint.
                if last_ingress.elapsed()
                    >= std::time::Duration::from_millis(profile_params.read_buffer_idle_ms)
                {
                    slab.trim_idle(current_pressure != MemoryPressure::None);
                    batch_buffers.clear();
                    batch_buffers.shrink_to_fit();
                    keys.clear();
                    keys.shrink_to_fit();
                }
            }
            // Judged dispatcher outputs, at most
            // TURN_JUDGED_BUDGET per turn; the rest stays
            // stashed and keeps the loop hot (pending below)
            // instead of executing an unbounded burst.
            if !judged_pending.is_empty() {
                let mut chunk = std::mem::take(&mut judged_pending);
                if chunk.len() > TURN_JUDGED_BUDGET {
                    judged_pending = chunk.split_off(TURN_JUDGED_BUDGET);
                }
                execute_outputs(
                    &engine,
                    &tag,
                    chunk,
                    &hijack_addrs,
                    &mut tcp_engines,
                    &mut own_flows,
                    now_ms,
                    &mut flow_index,
                    &wake,
                    &space_wanted,
                    &host_txs,
                    &stats,
                    udp_timeout,
                    udp_mapping,
                    udp_filtering,
                    udp_nat_max,
                    &dispatcher,
                    &stack_runtime,
                );
            }
        }
        // Arm before rechecking capacity. If a consumer races with
        // this scan, either the slot is visible or Notify has a permit.
        wake.arm();
        let mut pending = service_deferred || !judged_pending.is_empty();
        let mut transitory = false;
        for flow in own_flows.values() {
            transitory |= !flow.established;
            let conn = flow.conn;
            let Some(tcp) = tcp_engines[flow.queue].as_ref() else {
                continue;
            };
            // poll_with_ingress may have expired a flow after the service
            // phase. Reap it before parking on a distant dispatch deadline.
            pending |= tcp.state(conn).is_none()
                || tcp.is_reset(conn)
                || (flow.notified_eof && tcp.state(conn) == Some(TcpState::Closed));
            pending |= flow.established && flow.inbound_len > 0 && tcp.write_space(conn) > 0;
            // The 256 KiB cap may have delayed an EOF/Abort whose
            // notification was already consumed before this drain.
            pending |= flow.inbound_len < 256 * 1024 && !flow.from_bridge.is_empty();
            if flow.established
                && !flow.notified_eof
                && (tcp.read_ready_len(conn) > 0 || tcp.peer_eof(conn))
            {
                pending |= upload_ready(&flow.to_bridge, &space_wanted);
            }
        }
        // Engine output backpressured behind a full egress
        // channel: wait for channel capacity (reserve)
        // instead of pacing retries on a 1ms timer. One
        // queue's reserve is enough to wake the turn; the
        // service phase drains every queue.
        let egress_wait_queue = tcp_engines.iter().position(|engine_tcp| {
            engine_tcp
                .as_ref()
                .is_some_and(|engine_tcp| engine_tcp.output_len() > 0)
        });
        // Established TCP flows have their own deadlines. Only state
        // requiring short maintenance keeps the 1 s sweep alive.
        let short_sweep = transitory
            || !fragments.sets.is_empty()
            || pressure_source.is_some()
            || slab.pooled() > slab.low_water()
            || batch_buffers.capacity() > 0
            || stack_runtime.system.as_ref().is_some_and(|system| {
                let state = system.state.lock().unwrap();
                state.sessions() > 0 || !state.pending.is_empty()
            });
        let delay: Option<std::time::Duration> = if pending {
            Some(std::time::Duration::ZERO)
        } else {
            let now_ms = started.elapsed().as_millis() as u64;
            let engine_delay = if own_engine {
                tcp_engines
                    .iter()
                    .flatten()
                    .filter_map(|engine_tcp| engine_tcp.next_deadline_ms())
                    .min()
                    .map(|deadline| {
                        std::time::Duration::from_millis(deadline.saturating_sub(now_ms))
                    })
            } else {
                None
            };
            let gate = std::time::Duration::from_secs(1).saturating_sub(last_sweep.elapsed());
            let sweep_delay = if short_sweep {
                Some(gate)
            } else {
                dispatcher.next_sweep_delay().map(|delay| delay.max(gate))
            };
            match (engine_delay, sweep_delay) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        };
        // Keep the profile's byte and frame limits under pressure.
        // Only the first receive can park. After that, empty ends a turn.
        let burst_bytes = match current_pressure {
            MemoryPressure::None => profile_params.engine_burst_bytes,
            MemoryPressure::Warning => profile_params.engine_burst_bytes / 2,
            MemoryPressure::Critical => 0,
        };
        batch_buffers.clear();
        tokio::select! {
            biased;
            count = ingress_rx.begin_batch(&mut batch_buffers, profile_params.read_batch, burst_bytes) => {
                if count == 0 { break; }
                let mut batch_bytes: usize = batch_buffers.iter().map(Vec::len).sum();
                while batch_buffers.len() < profile_params.read_batch
                    && batch_bytes < burst_bytes
                {
                    match ingress_rx.try_recv() {
                        Ok(packet) => {
                            batch_bytes += packet.len();
                            batch_buffers.push(packet);
                        }
                        Err(_) => break,
                    }
                }
                last_ingress = Instant::now();
                // Do not timestamp a fresh burst with the pre-sleep clock.
                let elapsed = started.elapsed();
                let now_ms = elapsed.as_millis() as u64;
                for tcp in tcp_engines.iter_mut().flatten() {
                    tcp.set_pacing_clock(elapsed);
                }
                // The producer can publish more while we validate the
                // first frames. Check once more before switching to
                // service. A miss ends the turn, with no extra wait.
                let mut size = batch_buffers.len();
                let mut initial = batch_buffers.drain(..);
                while let Some(packet) = initial.next().or_else(|| {
                    if size >= profile_params.read_batch || batch_bytes >= burst_bytes {
                        return None;
                    }
                    let more = ingress_rx.try_recv().ok()?;
                    size += 1;
                    batch_bytes += more.len();
                    Some(more)
                }) {
                    handle_packet(
                        &engine, &tag, packet, &hijack_addrs, &local_addrs,
                        &mut tcp_engines,
                        &mut own_flows, now_ms, &mut flow_index,
                        &mut fragments, &wake, &space_wanted, &host_txs, &stats,
                        udp_timeout, udp_mapping, udp_filtering, udp_nat_max,
                        &dispatcher, &judged_tx, &stack_runtime,
                    ).await;
                }
                stats.ingress_batch_sizes[(size.ilog2() as usize).min(6)].fetch_add(1, Ordering::Relaxed);
                stats.packets_in.fetch_add(size as u64, Ordering::Relaxed);
                stats.ingress_batches.fetch_add(1, Ordering::Relaxed);
                stats
                    .ingress_batch_packets
                    .fetch_add(size as u64, Ordering::Relaxed);
            }
            outputs = judged_rx.recv() => {
                if let Some(outputs) = outputs {
                    judged_pending.extend(outputs);
                }
            }
            _ = wake.notified() => {}
            _ = async {
                match egress_wait_queue {
                    Some(queue) => {
                        let _ = host_txs[queue].reserve().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = async {
                match delay {
                    Some(delay) if delay.is_zero() => tokio::task::yield_now().await,
                    Some(delay) => tokio::time::sleep(delay).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_packet(
    engine: &Arc<dyn DialContext>,
    tag: &str,
    packet: Vec<u8>,
    hijack_addrs: &[IpAddr],
    local_addrs: &[IpAddr],
    tcp_engines: &mut [Option<TcpEngine>],
    own_flows: &mut HashMap<FlowKey, Flow>,
    now_ms: u64,
    flow_index: &mut HashMap<FlowKey, usize>,
    fragments: &mut FragmentCache,
    wake: &Arc<StackWake>,
    space_wanted: &Arc<AtomicBool>,
    host_txs: &[mpsc::Sender<Vec<u8>>],
    stats: &Arc<StatsInner>,
    udp_timeout: std::time::Duration,
    udp_mapping: adapter::NatBehavior,
    udp_filtering: adapter::NatBehavior,
    udp_nat_max: u32,
    dispatcher: &Arc<FlowDispatcher>,
    judged_tx: &mpsc::Sender<Vec<DispatchOutput>>,
    stack_runtime: &StackRuntime,
) {
    let Some(mut parsed) = parse_ip(&packet) else {
        stats.malformed_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let packet = if parsed.fragmented {
        let result = fragments.ingest(&packet, |first| {
            send_egress(host_txs, build_icmp_fragment_time_exceeded(&first), stats);
        });
        stats
            .fragment_sets_expired
            .store(fragments.expired, Ordering::Relaxed);
        match result {
            Ok(Some(reassembled)) => {
                let Some(reparsed) = parse_ip(&reassembled).filter(|p| !p.fragmented) else {
                    stats.fragments_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                stats.fragments_reassembled.fetch_add(1, Ordering::Relaxed);
                parsed = reparsed;
                reassembled
            }
            Ok(None) => return,
            Err(()) => {
                stats.fragments_dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    } else {
        packet
    };
    let Some(packet) = validate_ingress_packet(packet, &parsed, stats) else {
        stats.malformed_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let payload = &packet[parsed.payload_offset.min(packet.len())..];
    if parsed.protocol == PROTO_TCP && payload.len() >= 20 {
        let src_port = u16::from_be_bytes([payload[0], payload[1]]);
        let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
        // loopback_address hairpin, before judging in every
        // stack (go handleLoopbackHairpin, system
        // dispatchIPv4/6 + processIPv4/6TCP loopback rewrite,
        // gVisor TCP forwarder): swap addresses, keep ports,
        // write back to the TUN.
        if stack_runtime.loopback.contains(&parsed.dst) {
            let mut packet = packet;
            if rewrite_tcp(
                &mut packet,
                parsed.payload_offset,
                parsed.dst,
                None,
                parsed.src,
                None,
            ) {
                send_egress(host_txs, packet, stats);
            }
            return;
        }
        // System/mixed return path: kernel listener ->
        // next:nat packets bypass the dispatcher
        // (dispatchIPv4/6 source check) and are rewritten
        // back to destination -> source. Unknown NAT port
        // drops (upstream "session not found").
        if let Some(system) = &stack_runtime.system {
            let v6 = parsed.src.is_ipv6();
            if let Some((interface, _next)) = system.addresses.pair(parsed.src) {
                if parsed.src == interface && src_port == system.listener_port(v6) {
                    let flags = payload[13];
                    let session = system
                        .state
                        .lock()
                        .unwrap()
                        .nat(v6)
                        .lookup_back(dst_port, flags);
                    if let Some((orig_src, orig_dst)) = session {
                        let mut packet = packet;
                        if rewrite_tcp(
                            &mut packet,
                            parsed.payload_offset,
                            orig_dst.0,
                            Some(orig_dst.1),
                            orig_src.0,
                            Some(orig_src.1),
                        ) {
                            send_egress(host_txs, packet, stats);
                        }
                    }
                    return;
                }
            }
        }
        // Established TCP flows are owned by the stack; the
        // dispatcher only sees new flows (sing-tun go engine
        // handles known conns before dispatch). System/mixed
        // flows rewrite through the NAT instead.
        let key = ((parsed.src, src_port), (parsed.dst, dst_port));
        if payload[13] & (FLAG_SYN | FLAG_ACK) == FLAG_SYN {
            let isn = u32::from_be_bytes(payload[4..8].try_into().unwrap());
            retire_replaced_syn(key, isn, tcp_engines, own_flows, flow_index);
        }
        if let Some(&queue) = flow_index.get(&key) {
            if stack_runtime.system.is_some() {
                stack_runtime.system_forward(packet, &parsed, None, false, host_txs, stats);
            } else if let Some(tcp) = tcp_engines[queue].as_mut() {
                // The SYN already fixed the owning queue and the IP/TCP
                // headers were validated above. Skip the generic IP demux.
                tcp.input_parsed_owned(packet, &parsed, now_ms);
                if tcp.output_len() != 0 {
                    drain_engine(&mut tcp_engines[queue], &host_txs[queue], stats);
                }
            }
            return;
        }
    }
    if parsed.protocol == PROTO_ICMPV4 || parsed.protocol == PROTO_ICMPV6 {
        let echo = match parsed.protocol {
            PROTO_ICMPV4 => payload.first() == Some(&8),
            _ => payload.first() == Some(&128),
        };
        if echo {
            stats.icmp_echo_requests.fetch_add(1, Ordering::Relaxed);
            // Echo to the tun itself is answered by the stack
            // via a local_stack accept verdict; JudgeFlow still
            // applies route reject first, as before.
        }
    }
    match dispatcher.begin(packet) {
        Begin::Unhandled(packet) => {
            // Non-flow packet (other protocol / non-echo
            // ICMP): stack path (PMTU etc.). System/mixed
            // drop it (processIPv4/6 default: no writeback;
            // non-echo ICMP is not answered).
            if stack_runtime.system.is_none() {
                // Upper protocol the stack does not implement
                // (not TCP/UDP/ICMP): generate ICMP
                // protocol-unreachable / parameter-problem
                // like a host stack, instead of a silent
                // drop. Short/malformed TCP/UDP/ICMP still
                // goes to the stack path (PMTU handling).
                let unknown_protocol = parse_ip(&packet).is_some_and(|parsed| {
                    !matches!(
                        parsed.protocol,
                        PROTO_TCP | PROTO_UDP | PROTO_ICMPV4 | PROTO_ICMPV6
                    )
                });
                if unknown_protocol {
                    let reply = build_icmp_protocol_unreachable(&packet);
                    if !reply.is_empty() {
                        send_egress(host_txs, reply, stats);
                    }
                } else {
                    stack_ingress(tcp_engines, packet, now_ms, host_txs, stats);
                }
            }
        }
        Begin::Outputs(outputs) => execute_outputs(
            engine,
            tag,
            outputs,
            hijack_addrs,
            tcp_engines,
            own_flows,
            now_ms,
            flow_index,
            wake,
            space_wanted,
            host_txs,
            stats,
            udp_timeout,
            udp_mapping,
            udp_filtering,
            udp_nat_max,
            dispatcher,
            stack_runtime,
        ),
        Begin::Judge { key, first_packet } => {
            // JudgeFlow runs off the stack loop; later packets
            // of the flow are held by the dispatcher meanwhile.
            let Some(parsed) = parse_ip(&first_packet) else {
                return;
            };
            let payload = &first_packet[parsed.payload_offset.min(first_packet.len())..];
            let (network, src_port, dst_port, first_payload) = match parsed.protocol {
                PROTO_TCP => (
                    "tcp",
                    u16::from_be_bytes([payload[0], payload[1]]),
                    u16::from_be_bytes([payload[2], payload[3]]),
                    Vec::new(),
                ),
                PROTO_UDP => (
                    "udp",
                    u16::from_be_bytes([payload[0], payload[1]]),
                    u16::from_be_bytes([payload[2], payload[3]]),
                    payload[8..].to_vec(),
                ),
                _ => ("icmp", 0, 0, Vec::new()),
            };
            let request = FlowJudgeRequest {
                inbound: tag.to_string(),
                network: network.to_string(),
                source: std::net::SocketAddr::new(parsed.src, src_port),
                destination: std::net::SocketAddr::new(parsed.dst, dst_port),
                dns_hijack_address: hijack_addrs.contains(&parsed.dst),
                local_address: local_addrs.contains(&parsed.dst),
                first_payload,
            };
            let engine = engine.clone();
            let dispatcher = dispatcher.clone();
            let judged_tx = judged_tx.clone();
            let wake = wake.clone();
            let tag = tag.to_string();
            runtime::spawn_scoped(async move {
                let verdict = match engine.judge_flow(&request).await {
                    Ok(verdict) => verdict,
                    Err(error) => {
                        engine.log_tagged(
                            common::LogLevel::Warn,
                            &common::instance_log_tag("inbound", "tun", &tag),
                            format!(
                                "tun[{tag}] judge flow {} {} -> {} failed: {error}",
                                request.network, request.source, request.destination
                            ),
                        );
                        FlowVerdict::new(FlowAction::Drop)
                    }
                };
                let outputs = dispatcher.finish(key, verdict);
                if judged_tx.send(outputs).await.is_ok() {
                    wake.notify_one();
                }
            });
        }
    }
}

/// Execute dispatcher outputs on the stack loop: accepted TCP
/// creates the own-engine flow, accepted UDP/ICMP spawn the
/// engine paths, DNS hijack spawns the exchange, synthesized
/// replies go back to the host.
#[allow(clippy::too_many_arguments, clippy::map_entry)]
fn execute_outputs(
    engine: &Arc<dyn DialContext>,
    tag: &str,
    outputs: Vec<DispatchOutput>,
    hijack_addrs: &[IpAddr],
    tcp_engines: &mut [Option<TcpEngine>],
    own_flows: &mut HashMap<FlowKey, Flow>,
    now_ms: u64,
    flow_index: &mut HashMap<FlowKey, usize>,
    wake: &Arc<StackWake>,
    space_wanted: &Arc<AtomicBool>,
    host_txs: &[mpsc::Sender<Vec<u8>>],
    stats: &Arc<StatsInner>,
    udp_timeout: std::time::Duration,
    udp_mapping: adapter::NatBehavior,
    udp_filtering: adapter::NatBehavior,
    udp_nat_max: u32,
    dispatcher: &Arc<FlowDispatcher>,
    stack_runtime: &StackRuntime,
) {
    for output in outputs {
        match output {
            DispatchOutput::Consumed => {}
            DispatchOutput::Reply(reply) => {
                send_egress(host_txs, reply, stats);
            }
            DispatchOutput::Stack { packet, verdict } => {
                let Some(parsed) = parse_ip(&packet) else {
                    continue;
                };
                // System/mixed: accepted TCP NAT-rewrites to
                // the kernel listener; a rejected SYN (no
                // verdict) is answered RST here so it never
                // reaches the listener; local ICMP echo is
                // answered directly. Other protocols drop.
                if stack_runtime.system.is_some() {
                    match parsed.protocol {
                        PROTO_TCP => {
                            let payload = &packet[parsed.payload_offset.min(packet.len())..];
                            if payload.len() >= 20 {
                                let src_port = u16::from_be_bytes([payload[0], payload[1]]);
                                let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
                                let is_syn = payload[13] & 0x02 != 0 && payload[13] & 0x10 == 0;
                                if verdict.is_none() && is_syn {
                                    let rst = build_tcp_rst(&packet, parsed.payload_offset);
                                    send_egress(host_txs, rst, stats);
                                    stats.tcp_rejected.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    let hijack = hijack_addrs.contains(&parsed.dst);
                                    let key = ((parsed.src, src_port), (parsed.dst, dst_port));
                                    let known = flow_index.contains_key(&key);
                                    if stack_runtime.system_forward(
                                        packet, &parsed, verdict, hijack, host_txs, stats,
                                    ) && !known
                                    {
                                        flow_index.insert(key, 0);
                                        stats.tcp_flows.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        PROTO_ICMPV4 | PROTO_ICMPV6 => {
                            let reply = build_icmp_echo_reply(&packet);
                            if !reply.is_empty() {
                                send_egress(host_txs, reply, stats);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                let payload = &packet[parsed.payload_offset.min(packet.len())..];
                let is_syn = parsed.protocol == PROTO_TCP
                    && payload.len() >= 20
                    && payload[13] & 0x02 != 0
                    && payload[13] & 0x10 == 0;
                let queue = queue_for_packet(&packet, tcp_engines.len());
                if is_syn && verdict.is_some() && tcp_engines[queue].is_some() {
                    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
                    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
                    let key = ((parsed.src, src_port), (parsed.dst, dst_port));
                    let client_isn = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                    retire_replaced_syn(key, client_isn, tcp_engines, own_flows, flow_index);
                    if !flow_index.contains_key(&key) {
                        let defer_syn = !verdict.as_ref().is_some_and(client_first);
                        let conn = tcp_engines[queue].as_mut().and_then(|tcp| {
                            if defer_syn {
                                tcp.reserve_syn(&packet, now_ms)
                            } else {
                                tcp.accept_syn(&packet, now_ms)
                            }
                        });
                        drain_engine(&mut tcp_engines[queue], &host_txs[queue], stats);
                        let Some(conn) = conn else {
                            // Capacity: SYN dropped silently
                            // (counted in engine stats).
                            continue;
                        };
                        let (to_bridge, from_stack) = mpsc::channel::<UploadBatch>(UPLOAD_SLOTS);
                        let (to_stack, from_bridge) = mpsc::channel::<FlowMsg>(8);
                        flow_index.insert(key, queue);
                        own_flows.insert(
                            key,
                            Flow {
                                src: (parsed.src, src_port),
                                dst: (parsed.dst, dst_port),
                                to_bridge,
                                from_bridge,
                                inbound: VecDeque::new(),
                                inbound_len: 0,
                                inbound_off: 0,
                                bridge_eof: false,
                                notified_eof: false,
                                conn,
                                client_isn,
                                resume: None,
                                queue,
                                close_write_sent: false,
                                created: Instant::now(),
                                established: false,
                            },
                        );
                        stats.tcp_flows.fetch_add(1, Ordering::Relaxed);
                        let hijack = hijack_addrs.contains(&parsed.dst);
                        runtime::spawn_scoped(bridge_flow(
                            engine.clone(),
                            tag.to_string(),
                            (parsed.src, src_port),
                            (parsed.dst, dst_port),
                            from_stack,
                            to_stack,
                            wake.clone(),
                            space_wanted.clone(),
                            hijack,
                            verdict,
                            defer_syn,
                        ));
                        continue;
                    }
                }
                stack_ingress(tcp_engines, packet, now_ms, host_txs, stats);
            }
            DispatchOutput::Dns { packet } => {
                let Some(parsed) = parse_ip(&packet) else {
                    continue;
                };
                let payload = &packet[parsed.payload_offset.min(packet.len())..];
                if payload.len() < 8 {
                    continue;
                }
                let src_port = u16::from_be_bytes([payload[0], payload[1]]);
                let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
                let Some(permit) = runtime::udp_dispatch_permit(&stats.udp_gate()) else {
                    stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                stats.udp_dns_hijacked.fetch_add(1, Ordering::Relaxed);
                let engine = engine.clone();
                let tag = tag.to_string();
                let host_txs = host_txs.to_vec();
                let stats = stats.clone();
                let query = payload[8..].to_vec();
                let (dst_ip, src_ip) = (parsed.dst, parsed.src);
                runtime::spawn_scoped(async move {
                    let _permit = permit;
                    let bound = engine.dns_hijack_timeout();
                    let question = dns_question_label(&query);
                    let flow = Target {
                        host: dst_ip.to_string(),
                        port: dst_port,
                        network: "udp".into(),
                        inbound: tag.clone(),
                        meta: common::TargetMeta {
                            source_ip: Some(src_ip),
                            source_port: Some(src_port),
                            protocol: Some("dns".into()),
                            ..Default::default()
                        },
                    };
                    let resp = match tokio::time::timeout(
                        bound,
                        engine.dns_exchange_for_flow(&query, &flow),
                    )
                    .await
                    {
                        Ok(Ok(resp)) => resp,
                        Ok(Err(error)) if error.is_dns_no_reply() => return,
                        Ok(Err(error)) => {
                            adapter::record_dns_hijack_failed();
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &common::instance_log_tag("inbound", "tun", &tag),
                                format!(
                                    "tun[{tag}] dns hijack exchange {question} failed: {error}"
                                ),
                            );
                            dns_servfail(&query)
                        }
                        Err(_) => {
                            adapter::record_dns_hijack_failed();
                            engine.log_tagged(
                                common::LogLevel::Warn, &common::instance_log_tag("inbound", "tun", &tag),
                                format!(
                                    "tun[{tag}] dns hijack exchange {question} timeout after {bound:?}"
                                ),
                            );
                            dns_servfail(&query)
                        }
                    };
                    if !resp.is_empty() {
                        let reply = build_udp_packet(dst_ip, dst_port, src_ip, src_port, &resp);
                        send_egress(&host_txs, reply, &stats);
                    }
                });
            }
            DispatchOutput::Udp {
                packet,
                verdict,
                session,
            } => {
                let Some(parsed) = parse_ip(&packet) else {
                    continue;
                };
                let payload = &packet[parsed.payload_offset.min(packet.len())..];
                if payload.len() < 8 {
                    continue;
                }
                let src_port = u16::from_be_bytes([payload[0], payload[1]]);
                let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
                let engine = engine.clone();
                let tag = tag.to_string();
                let host_txs = host_txs.to_vec();
                let stats = stats.clone();
                let src = (parsed.src, src_port);
                // Pre-match handoff destination (override /
                // FakeIP domain) wins over the packet address.
                let dst = match &verdict.target {
                    Some(target) => common::UdpAddr::new(target.host.clone(), target.port),
                    None => common::UdpAddr::new(parsed.dst.to_string(), dst_port),
                };
                let payload = payload[8..].to_vec();
                let route_timeout = verdict.udp_timeout;
                let leaf = verdict.leaf.clone();
                let matched_rule = verdict.matched_rule;
                let groups = verdict.groups.clone();
                let accepted_target = verdict.target.clone();
                // Replies return through the dispatcher NAT
                // session (filtering/unmapping/synthesis);
                // the engine session only transports.
                let reply_sink = match session {
                    Some(session_id) => {
                        let dispatcher = dispatcher.clone();
                        adapter::ReplySink::Callback(Arc::new(move |source, payload| {
                            dispatcher.udp_reply(session_id, source, &payload);
                        }))
                    }
                    None => adapter::ReplySink::Tun {
                        host_tx: host_txs[queue_for_packet(&packet, host_txs.len())].clone(),
                        client: src,
                    },
                };
                let Some(permit) = runtime::udp_dispatch_permit(&stats.udp_gate()) else {
                    stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                runtime::spawn_scoped(async move {
                    let _permit = permit;
                    let result = engine
                        .udp_forward_accepted(
                            &tag,
                            src,
                            &dst,
                            &payload,
                            route_timeout,
                            udp_timeout,
                            udp_mapping,
                            udp_filtering,
                            udp_nat_max,
                            reply_sink,
                            leaf.as_deref(),
                            matched_rule,
                            &groups,
                            accepted_target.as_ref(),
                        )
                        .await;
                    match result {
                        Ok(()) => {
                            stats.udp_forwarded.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &common::instance_log_tag("inbound", "tun", &tag),
                                format!(
                                    "tun[{tag}] udp forward {}:{} failed: {error}",
                                    dst.host, dst.port
                                ),
                            );
                            stats.udp_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
            DispatchOutput::Icmp { packet, verdict: _ } => {
                // system/mixed/gvisor answer accepted echo
                // locally (rewriteEchoReply / gVisor ICMP
                // forwarder), no ping-port forwarding.
                if stack_runtime.kind.local_echo_reply() {
                    let reply = build_icmp_echo_reply(&packet);
                    if reply.is_empty() {
                        stats.icmp_dropped.fetch_add(1, Ordering::Relaxed);
                    } else if send_egress(host_txs, reply, stats) {
                        stats.icmp_forwarded.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
                let Some(parsed) = parse_ip(&packet) else {
                    continue;
                };
                let payload = &packet[parsed.payload_offset.min(packet.len())..];
                if payload.len() < 8 {
                    continue;
                }
                let identifier = u16::from_be_bytes([payload[4], payload[5]]);
                let sequence = u16::from_be_bytes([payload[6], payload[7]]);
                let data = payload[8..].to_vec();
                let engine = engine.clone();
                let tag = tag.to_string();
                let host_txs = host_txs.to_vec();
                let stats = stats.clone();
                let (src, dst) = (parsed.src, parsed.dst);
                runtime::spawn_scoped(async move {
                    match engine
                        .icmp_echo(&tag, src, dst, identifier, sequence, &data)
                        .await
                    {
                        Ok(Some(reply)) if !reply.is_empty() => {
                            if send_egress(&host_txs, reply, &stats) {
                                stats.icmp_forwarded.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Ok(_) => {
                            stats.icmp_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &common::instance_log_tag("inbound", "tun", &tag),
                                format!("tun[{tag}] icmp echo {dst} failed: {error}"),
                            );
                            stats.icmp_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        }
    }
}

/// Bind the system/mixed stack kernel listener on the tun
/// interface address (sing-tun `stack_system.go` start),
/// retrying transient failures 3 times. With `netns` the
/// socket is created inside that namespace (Linux setns in
/// `net::bind_tcp_listener`; non-Linux errors explicitly).
async fn bind_system_listener(
    interface: IpAddr,
    netns: Option<&str>,
) -> Result<tokio::net::TcpListener, CoreError> {
    let dialer = common::DialerOptions {
        netns: netns.map(str::to_string),
        ..Default::default()
    };
    let mut last_error = None;
    for _ in 0..3 {
        match net::bind_tcp_listener(std::net::SocketAddr::new(interface, 0), &dialer).await {
            Ok(listener) => return Ok(listener),
            Err(error) => {
                // retryableListenError: only EADDRNOTAVAIL
                // retries (address not yet assigned).
                let retryable = error.raw_os_error() == Some(99);
                last_error = Some(error);
                if !retryable {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
    Err(msg(last_error.map(|e| e.to_string()).unwrap_or_default()))
}

pub async fn start_tun_stack(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: TunOptions,
    channel: PacketChannel,
    host_applied: bool,
    handled_fields: &[&str],
) -> Result<TunHandle, CoreError> {
    start_tun_stack_batched(
        engine,
        tag,
        options,
        channel,
        host_applied,
        handled_fields,
        None,
    )
    .await
}

pub(crate) fn check_tun_fields(
    tag: &str,
    options: &TunOptions,
    host_applied: bool,
    handled_fields: &[&str],
) -> Result<(), CoreError> {
    let mut unimplemented: Vec<String> = unimplemented_platform_fields(options)
        .into_iter()
        .filter(|field| {
            !handled_fields
                .iter()
                .any(|handled| field == handled || field.starts_with(&format!("{handled} ")))
        })
        .collect();
    if !host_applied {
        for field in host_applied_fields(options) {
            unimplemented.push(format!(
                "{field} (host-owned: requires a platform open_tun callback)"
            ));
        }
    }
    if !unimplemented.is_empty() {
        return Err(msg(format!(
            "tun inbound {tag}: unimplemented platform fields: {}",
            unimplemented.join(", ")
        )));
    }
    Ok(())
}

pub(crate) async fn start_tun_stack_batched(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: TunOptions,
    channel: PacketChannel,
    host_applied: bool,
    handled_fields: &[&str],
    bursts: Option<common::inbound::BurstRx>,
) -> Result<TunHandle, CoreError> {
    check_tun_fields(tag, &options, host_applied, handled_fields)?;
    // address may be empty: official option/tun.go has no
    // default and no requirement (only the system stack errors
    // on a missing interface address, sing-tun stack_system.go).
    let kind = StackKind::parse(&options.stack)
        .map_err(|error| msg(format!("tun inbound {tag}: {error}")))?;
    // protocol/tun/inbound.go: multi_queue requires the
    // sing-tun own stack ("" / "go").
    if options.multi_queue && kind != StackKind::Go {
        return Err(msg(
            "`multi_queue` requires sing-tun's own TCP/IP stack, remove `stack` to use it",
        ));
    }
    // System/mixed bind the kernel listener on the interface
    // address; with `netns` the socket is created inside the
    // named namespace (upstream listenNetworkNamespace via
    // common/listener), so it only sees the tun interface
    // there. Non-Linux netns errors explicitly in
    // net::bind_tcp_listener; a host platform that does not
    // declare `netns` handled already errored above.
    let mut system_listeners: Vec<(bool, tokio::net::TcpListener)> = Vec::new();
    let system = if kind.kernel_tcp() {
        let addresses = system_addresses(&options.address)
            .map_err(|error| msg(format!("tun inbound {tag}: {error}")))?;
        let mut port4 = 0u16;
        let mut port6 = 0u16;
        // stack_system.go start(): listen on the interface
        // address, retrying transient failures 3 times.
        for (v6, pair) in [
            (false, addresses.v4.map(|(a, _)| IpAddr::V4(a))),
            (true, addresses.v6.map(|(a, _)| IpAddr::V6(a))),
        ] {
            let Some(interface) = pair else { continue };
            let listener = bind_system_listener(interface, options.netns.as_deref())
                .await
                .map_err(|error| {
                    msg(format!(
                        "tun inbound {tag}: stack={} listen on {interface}: {error} \
                         (the interface address must be local to this process; \
                         on Linux the TUN address must be assigned before start)",
                        kind.name()
                    ))
                })?;
            let port = listener.local_addr().map(|addr| addr.port()).unwrap_or(0);
            if v6 {
                port6 = port;
            } else {
                port4 = port;
            }
            system_listeners.push((v6, listener));
        }
        Some(SystemRuntime {
            addresses,
            port4,
            port6,
            state: Arc::new(std::sync::Mutex::new(SystemNatState::default())),
        })
    } else {
        None
    };
    let stack_runtime = StackRuntime {
        kind,
        system,
        loopback: options
            .loopback_address
            .iter()
            .filter_map(|addr| addr.parse().ok())
            .collect(),
    };
    let stats = Arc::new(StatsInner::default());
    let stop = Arc::new(AtomicBool::new(false));
    let tag = tag.to_string();
    let task_stats = stats.clone();
    let task_stop = stop.clone();
    let task = runtime::spawn_scoped(async move {
        run_stack(
            engine,
            tag,
            options,
            channel,
            task_stats,
            task_stop,
            stack_runtime,
            system_listeners,
            bursts,
        )
        .await;
    });
    Ok(TunHandle { stats, stop, task })
}

#[cfg(test)]
mod dns_hijack_tests {
    use super::{dns_servfail, looks_like_dns_query, FragmentCache};

    fn ipv4_fragment(id: u16, offset_bytes: usize, more: bool, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&(total as u16).to_be_bytes());
        packet.extend_from_slice(&id.to_be_bytes());
        let field = ((more as u16) << 13) | ((offset_bytes / 8) as u16);
        packet.extend_from_slice(&field.to_be_bytes());
        packet.extend_from_slice(&[64, 17, 0, 0]);
        packet.extend_from_slice(&[192, 0, 2, 2]);
        packet.extend_from_slice(&[192, 0, 2, 3]);
        let sum = super::packet_checksum(&packet);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn fragment_checksum_duplicate_expiry_and_capacity_are_distinct() {
        let mut cache = FragmentCache::with_max_sets(1);
        let head = ipv4_fragment(21, 0, true, &[0; 16]);
        let tail = ipv4_fragment(21, 16, false, &[1; 8]);
        let mut bad = head.clone();
        bad[8] ^= 1;
        assert!(cache.ingest(&bad, |_| unreachable!()).is_err());
        assert!(cache.sets.is_empty());
        assert_eq!(cache.ingest(&head, |_| unreachable!()), Ok(None));
        assert_eq!(cache.ingest(&head, |_| unreachable!()), Ok(None));
        let other = ipv4_fragment(22, 0, true, &[3; 16]);
        let mut bad_tail = tail.clone();
        bad_tail[10] ^= 1;
        assert!(cache.ingest(&bad_tail, |_| unreachable!()).is_err());
        assert!(cache.ingest(&tail, |_| unreachable!()).unwrap().is_some());
        assert_eq!(cache.ingest(&head, |_| unreachable!()), Ok(None));
        assert_eq!(cache.ingest(&other, |_| unreachable!()), Ok(None));
        assert_eq!(cache.sets.len(), 1);
        assert_eq!(cache.sets.keys().next().unwrap().2, 22);
        assert_eq!(cache.expired, 0);
        assert_eq!(cache.ingest(&head, |_| unreachable!()), Ok(None));
        cache.sets.values_mut().next().unwrap().created -= super::FRAG_TIMEOUT;
        let mut expired = Vec::new();
        assert_eq!(cache.ingest(&other, |first| expired.push(first)), Ok(None));
        assert_eq!(expired, vec![head]);
        assert_eq!(cache.expired, 1);
        cache.sets.values_mut().next().unwrap().created -= super::FRAG_TIMEOUT;
        assert_eq!(cache.ingest(&other, |first| expired.push(first)), Ok(None));
        assert_eq!(expired[1], other);
        assert_eq!(cache.expired, 2);
    }

    #[test]
    fn trimmed_udp_length_and_icmp_shape_are_revalidated() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let stats = std::sync::Arc::new(super::StatsInner::default());
        for (src, dst) in [
            (
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            ),
            (
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::from(2u128)),
            ),
        ] {
            let original = common::build_udp_packet(src, 1001, dst, 1002, b"pad");
            let mut padded = original.clone();
            padded.extend_from_slice(&[0; 5]);
            let len = padded.len();
            if src.is_ipv4() {
                padded[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                padded[10..12].fill(0);
                let sum = super::packet_checksum(&padded[..20]);
                padded[10..12].copy_from_slice(&sum.to_be_bytes());
            } else {
                padded[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
            }
            let parsed = super::parse_ip(&padded).unwrap();
            assert_eq!(
                super::validate_ingress_packet(padded, &parsed, &stats),
                Some(original)
            );
            let reply = if src.is_ipv4() { 0 } else { 129 };
            for msg in [&[reply, 1, 0, 0, 0, 0, 0, 0][..], &[3, 0, 0, 0][..]] {
                let pkt = common::build_icmp_packet(src, dst, msg);
                let parsed = super::parse_ip(&pkt).unwrap();
                assert!(super::validate_ingress_packet(pkt, &parsed, &stats).is_none());
            }
        }
    }

    #[test]
    fn host_egress_snapshot_includes_both_queues_and_limiter() {
        use super::*;
        let stats = Arc::new(StatsInner::default());
        let (tx, mut rx) = mpsc::channel(1);
        let dispatcher = FlowDispatcher::with_icmp_limiter(
            DispatcherConfig::default(),
            tx.clone(),
            stats.icmp_limiter.clone(),
        );
        *stats.dispatcher.lock().unwrap() = Some(Arc::downgrade(&dispatcher));
        let src = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));
        let icmp = common::build_icmp_echo_packet(src, dst, 1, 1, b"x", true);
        let hosts = [tx];
        assert!(send_egress(&hosts, icmp.clone(), &stats));
        assert!(!send_egress(&hosts, icmp.clone(), &stats));
        assert!(rx.try_recv().is_ok());
        let later = Instant::now() + std::time::Duration::from_secs(60);
        for _ in 0..100 {
            assert!(stats.icmp_limiter.lock().unwrap().allow(later));
        }
        assert!(!send_egress(&hosts, icmp, &stats));
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.packets_out, 1);
        assert_eq!(snapshot.egress_dropped, 1);
        assert_eq!(snapshot.icmp_rate_limited, 1);
        assert_eq!(snapshot.icmp_forwarded, 0);

        // The accepted-UDP reply path writes directly to the same host queue.
        let udp = common::build_udp_packet(src, 18009, dst, 53, b"q");
        let Begin::Judge { key, .. } = dispatcher.begin(udp) else {
            panic!("new flow")
        };
        let out = dispatcher.finish(key, FlowVerdict::accept());
        let [DispatchOutput::Udp {
            session: Some(id), ..
        }] = out.as_slice()
        else {
            panic!("accepted UDP session")
        };
        for _ in 0..2 {
            dispatcher.udp_reply(*id, common::UdpAddr::new("127.0.0.2", 53), b"reply");
        }
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.packets_out, 2);
        assert_eq!(snapshot.egress_dropped, 2);
        assert_eq!(snapshot.dispatcher_udp_returned, 1);
        assert_eq!(snapshot.icmp_rate_limited, 1);
        assert_eq!(&rx.try_recv().unwrap()[28..], b"reply");
    }

    #[test]
    fn p2_f10_ninth_fragment_replaces_earliest_deadline() {
        let mut cache = FragmentCache::default();
        let head = |id| ipv4_fragment(id, 0, true, &[id as u8; 16]);
        for id in 1..=8 {
            assert_eq!(cache.ingest(&head(id), |_| unreachable!()), Ok(None));
        }
        // Make the earliest deadline independent of key and hash iteration order.
        for (key, set) in &mut cache.sets {
            if key.2 == 5 {
                set.created -= std::time::Duration::from_secs(1);
            }
        }
        let ids = |c: &FragmentCache| {
            let mut ids: Vec<_> = c.sets.keys().map(|k| k.2).collect();
            ids.sort_unstable();
            ids
        };
        let oversized = ipv4_fragment(9, 65528, false, &[0; 8]);
        assert!(cache.ingest(&oversized, |_| unreachable!()).is_err());
        assert_eq!(cache.ingest(&head(1), |_| unreachable!()), Ok(None));
        assert_eq!(ids(&cache), [1, 2, 3, 4, 5, 6, 7, 8]);
        let accepted = cache.ingest(&head(9), |_| unreachable!());
        assert_eq!(
            (accepted, ids(&cache)),
            (Ok(None), vec![1, 2, 3, 4, 6, 7, 8, 9])
        );
        assert_eq!(cache.expired, 0);
        for id in [9, 1] {
            let whole = cache.push(&ipv4_fragment(id, 16, false, &[42; 8])).unwrap();
            assert_eq!(&whole[20..36], &[id as u8; 16]);
            assert_eq!(&whole[36..], &[42; 8]);
        }
    }

    #[test]
    fn fragment_cache_entry_cap_and_timeout() {
        // Official sing-tun sizing: 8 entries, 3s expiry.
        assert_eq!(super::FRAG_TIMEOUT, std::time::Duration::from_secs(3));
        let mut cache = FragmentCache::default();
        let piece = [0u8; 16];
        for id in 0..12u16 {
            assert!(cache.push(&ipv4_fragment(id, 0, true, &piece)).is_none());
        }
        assert_eq!(cache.sets.len(), 8);
        assert!(cache.sets.keys().any(|key| key.2 == 11));
        // A set past the timeout does not merge with a new
        // datagram reusing the identification: the tail
        // alone cannot complete it.
        for set in cache.sets.values_mut() {
            set.created =
                std::time::Instant::now() - super::FRAG_TIMEOUT - std::time::Duration::from_secs(1);
        }
        assert!(cache
            .push(&ipv4_fragment(11, 16, false, &piece[..8]))
            .is_none());
        assert_eq!(cache.sets.len(), 8);
    }

    #[test]
    fn fragment_reassembly_ipv4_and_overlap_discard() {
        let mut cache = FragmentCache::default();
        let payload: Vec<u8> = (0..24u8).collect();
        // Out of order: tail first, then head.
        assert!(cache
            .push(&ipv4_fragment(7, 16, false, &payload[16..]))
            .is_none());
        let whole = cache
            .push(&ipv4_fragment(7, 0, true, &payload[..16]))
            .expect("set completes");
        assert_eq!(&whole[20..], &payload[..]);
        assert_eq!(
            u16::from_be_bytes([whole[2], whole[3]]) as usize,
            whole.len()
        );
        assert_eq!(u16::from_be_bytes([whole[6], whole[7]]) & 0x3fff, 0);
        assert_eq!(super::packet_checksum(&whole[..20]), 0);
        // Overlap with different bytes discards the set.
        assert!(cache
            .push(&ipv4_fragment(8, 0, true, &payload[..16]))
            .is_none());
        assert!(cache
            .push(&ipv4_fragment(8, 8, false, &payload[..8]))
            .is_none());
        assert!(
            cache
                .push(&ipv4_fragment(8, 16, false, &payload[16..]))
                .is_none(),
            "discarded set must not complete"
        );
        // External-review sequence: byte sum equals the declared
        // total (16 + 8 + 8 = 32) but the last piece lies at
        // 32..40, beyond it. Must discard, never panic.
        let piece = [0u8; 16];
        assert!(cache.push(&ipv4_fragment(9, 0, true, &piece)).is_none());
        assert!(cache
            .push(&ipv4_fragment(9, 24, false, &piece[..8]))
            .is_none());
        assert!(cache
            .push(&ipv4_fragment(9, 32, true, &piece[..8]))
            .is_none());
        // A later final fragment shrinking the total below an
        // already-held piece also discards the set.
        assert!(cache.push(&ipv4_fragment(10, 0, true, &piece)).is_none());
        assert!(cache
            .push(&ipv4_fragment(10, 32, true, &piece[..8]))
            .is_none());
        assert!(cache
            .push(&ipv4_fragment(10, 24, false, &piece[..8]))
            .is_none());
    }

    /// IPv6 fragment behind Hop-by-Hop + Destination Options
    /// extension headers (RFC 8200 section 4.5): the
    /// unfragmentable part survives reassembly with its
    /// next-header chain relinked past the Fragment header.
    fn ipv6_ext_fragment(id: u32, offset_bytes: usize, more: bool, data: &[u8]) -> Vec<u8> {
        // Fixed header: next = Hop-by-Hop (0).
        let payload_len = 8 + 8 + 8 + data.len();
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend_from_slice(&(payload_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 64]);
        packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        // Hop-by-Hop: next = Destination Options (60), len 0.
        packet.extend_from_slice(&[60, 0, 1, 0, 0, 0, 0, 0]);
        // Destination Options: next = Fragment (44), len 0.
        packet.extend_from_slice(&[44, 0, 1, 0, 0, 0, 0, 0]);
        // Fragment: next = UDP (17), offset/M, id.
        let field = (((offset_bytes / 8) as u16) << 3) | u16::from(more);
        packet.extend_from_slice(&[17, 0]);
        packet.extend_from_slice(&field.to_be_bytes());
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(data);
        packet
    }

    #[test]
    fn batch135_fragment_header_rules() {
        let mut cache = FragmentCache::default();
        let mut head = ipv4_fragment(1, 0, true, &[0; 16]);
        head[6] |= 0x40;
        head[10..12].fill(0);
        let sum = super::packet_checksum(&head[..20]);
        head[10..12].copy_from_slice(&sum.to_be_bytes());
        assert!(cache.ingest(&head, |_| {}).is_err());
        for next in [44, 6, 60] {
            let mut bad = ipv6_ext_fragment(9, 0, true, &[0; 8]);
            bad[56] = next;
            assert!(cache.ingest(&bad, |_| {}).is_err());
        }
        assert!(cache.sets.is_empty());
        let head = ipv6_ext_fragment(9, 0, true, &[0; 16]);
        let tail = ipv6_ext_fragment(9, 16, false, &[1; 5]);
        assert_eq!(cache.ingest(&head, |_| {}), Ok(None));
        assert!(cache
            .ingest(&ipv6_ext_fragment(9, 0, false, &[2; 8]), |_| {})
            .is_err());
        assert!(cache.ingest(&tail, |_| {}).unwrap().is_some());
    }

    #[test]
    fn fragment_reassembly_ipv6_extension_chain() {
        let mut cache = FragmentCache::default();
        let payload: Vec<u8> = (0..24u8).collect();
        assert!(cache
            .push(&ipv6_ext_fragment(7, 16, false, &payload[16..]))
            .is_none());
        let whole = cache
            .push(&ipv6_ext_fragment(7, 0, true, &payload[..16]))
            .expect("ext-chain set completes");
        // Fixed + HBH + DestOpts kept, Fragment header gone:
        // payload length = 16 ext + 24 data, chain 0 -> 60 -> 17.
        assert_eq!(whole.len(), 40 + 16 + 24);
        assert_eq!(u16::from_be_bytes([whole[4], whole[5]]) as usize, 16 + 24);
        assert_eq!(whole[6], 0, "fixed next = hop-by-hop");
        assert_eq!(whole[40], 60, "hbh next = dest-opts");
        assert_eq!(whole[48], 17, "dest-opts next relinked to UDP");
        assert_eq!(&whole[56..], &payload[..]);
        // Plain Fragment-first chain still reassembles.
        let plain = |offset: usize, more: bool, data: &[u8]| {
            let mut packet = vec![0x60, 0, 0, 0];
            packet.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
            packet.extend_from_slice(&[44, 64]);
            packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            let field = (((offset / 8) as u16) << 3) | u16::from(more);
            packet.extend_from_slice(&[17, 0]);
            packet.extend_from_slice(&field.to_be_bytes());
            packet.extend_from_slice(&9u32.to_be_bytes());
            packet.extend_from_slice(data);
            packet
        };
        assert!(cache.push(&plain(0, true, &payload[..16])).is_none());
        let whole = cache
            .push(&plain(16, false, &payload[16..]))
            .expect("plain set completes");
        assert_eq!(whole[6], 17);
        assert_eq!(&whole[40..], &payload[..]);
        // Timeout sweep returns the held first fragment for
        // the ICMP time-exceeded quote; sets without one
        // expire silently.
        let mut cache = FragmentCache::default();
        assert!(cache
            .push(&ipv6_ext_fragment(11, 0, true, &payload[..16]))
            .is_none());
        assert!(cache
            .push(&ipv6_ext_fragment(12, 16, false, &payload[16..]))
            .is_none());
        for set in cache.sets.values_mut() {
            set.created =
                std::time::Instant::now() - super::FRAG_TIMEOUT - std::time::Duration::from_secs(1);
        }
        let expired = cache.sweep();
        assert_eq!(expired.len(), 1, "only the set with a first fragment");
        let reply = super::build_icmp_fragment_time_exceeded(&expired[0]);
        assert_eq!((reply[40], reply[41]), (3, 1), "icmpv6 time exceeded");
        assert!(cache.sets.is_empty());
    }

    fn query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&[7]);
        q.extend_from_slice(b"example");
        q.extend_from_slice(&[3]);
        q.extend_from_slice(b"com");
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    #[test]
    fn servfail_preserves_id_and_question() {
        let resp = dns_servfail(&query());
        assert_eq!(&resp[..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x80, 0x80, "QR set");
        assert_eq!(resp[3] & 0x0f, 2, "SERVFAIL");
        assert_eq!(&resp[4..6], &[0, 1], "qdcount kept");
        assert_eq!(&resp[12..], &query()[12..], "question kept");
        assert!(dns_servfail(&[0u8; 4]).is_empty());
    }

    #[tokio::test]
    async fn system_listener_netns_bind() {
        // No netns: plain bind on loopback works.
        let listener = super::bind_system_listener("127.0.0.1".parse().unwrap(), None)
            .await
            .unwrap();
        assert_ne!(listener.local_addr().unwrap().port(), 0);
        // Bogus netns: explicit error naming the namespace,
        // never a silent host-namespace bind. (Non-Linux:
        // "`netns` is only supported on Linux".)
        let error = super::bind_system_listener(
            "127.0.0.1".parse().unwrap(),
            Some("/nonexistent-netns-xyz"),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("netns"), "{error}");
    }

    #[test]
    fn dns_payload_sniff_marker() {
        assert!(looks_like_dns_query(&query()));
        assert!(!looks_like_dns_query(b"hello world, not dns"));
        let mut response = query();
        response[2] |= 0x80;
        assert!(!looks_like_dns_query(&response));
    }
}

#[cfg(test)]
mod handshake_tests;

#[cfg(test)]
mod bridge_pump_tests {
    use super::StackWake;
    use super::{
        bridge_pump, drain_engine, queue_upload, upload_ready, FlowMsg, StatsInner, TcpEngine,
        TurnBudget, UploadBatch, UPLOAD_SLOTS,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn bounded_batch_preserves_pressure_order_and_shutdown() {
        let (tx, rx) = mpsc::channel(8);
        for i in 0..6 {
            tx.try_send(vec![i]).unwrap();
        }
        drop(tx);
        let mut input = super::DeviceInput::new(rx, None);
        let mut batch = Vec::new();
        assert_eq!(input.begin_batch(&mut batch, 64, 0).await, 1);
        assert!(input.queued());
        assert_eq!(input.begin_batch(&mut batch, 2, 1 << 20).await, 2);
        assert_eq!(input.begin_batch(&mut batch, 64, 1 << 20).await, 3);
        assert_eq!(input.begin_batch(&mut batch, 64, 1 << 20).await, 0);
        assert_eq!(batch.concat(), [0, 1, 2, 3, 4, 5]);
        assert!(!input.queued());
    }

    #[tokio::test]
    async fn bridge_data_only_signals_an_armed_scan() {
        let wake = StackWake::default();
        let (tx, mut rx) = mpsc::channel(2);
        tx.try_send(1).unwrap();
        wake.data_ready();
        wake.arm();
        assert_eq!(rx.try_recv().unwrap(), 1);
        assert!(wake.armed.load(Ordering::Acquire));
        for _ in 0..2 {
            wake.arm();
            for n in 2..=3 {
                tx.try_send(n).unwrap();
                wake.data_ready();
            }
            assert!(!wake.armed.load(Ordering::Acquire));
            tokio::time::timeout(Duration::from_secs(1), wake.notified())
                .await
                .unwrap();
            assert_eq!(rx.try_recv().unwrap(), 2);
            assert_eq!(rx.try_recv().unwrap(), 3);
        }
    }

    #[tokio::test]
    async fn device_burst_retains_tail_across_yield_and_close() {
        let (_single, rx) = tokio::sync::mpsc::channel(1);
        let (tx, bursts) = tokio::sync::mpsc::channel(2);
        tx.send(vec![vec![1], vec![2], vec![3]]).await.unwrap();
        tx.send(vec![vec![4]]).await.unwrap();
        drop(tx);
        let mut input = super::DeviceInput::new(rx, Some(bursts));
        assert_eq!(input.recv().await, Some(vec![1]));
        assert_eq!(input.try_recv().unwrap(), vec![2]);
        tokio::task::yield_now().await;
        assert_eq!(input.recv().await, Some(vec![3]));
        assert_eq!(input.try_recv().unwrap(), vec![4]);
        assert!(input.recv().await.is_none());
    }

    #[test]
    fn reserved_upload_space_guards_data_credit_and_eof() {
        let mut client = TcpEngine::new(Default::default());
        let mut server = TcpEngine::new(Default::default());
        server.enable_burst_acks();
        let src = ([192, 0, 2, 10].into(), 41000);
        let dst = ([192, 0, 2, 20].into(), 443);
        let c = client.connect(src, dst, 0).unwrap();
        let s = server.accept_syn(&client.take_output()[0], 1).unwrap();
        client.input_owned(server.take_output().pop().unwrap(), 2);
        server.input_owned(client.take_output().pop().unwrap(), 3);
        let data: Vec<_> = (0..2 * client.mss(c)).map(|i| i as u8).collect();
        assert_eq!(client.write(c, &data, 4), data.len());
        client.close_write(c, 4);
        for packet in client.take_output() {
            server.input_owned(packet, 5);
        }
        let (tx, mut rx) = mpsc::channel(1);
        let wanted = AtomicBool::new(false);
        let stats = StatsInner::default();
        let held = tx.try_reserve().unwrap();
        let cut = data.len() / 2 + 1;
        let mut budget = TurnBudget::new(cut);
        assert!(!queue_upload(&mut server, s, &tx, &mut budget, 6, &stats));
        assert_eq!(budget.remaining, cut);
        assert_eq!(server.read_ready_len(s), data.len());
        assert!(!upload_ready(&tx, &wanted));
        assert!(wanted.load(Ordering::SeqCst));
        drop(held);
        assert!(upload_ready(&tx, &wanted));
        assert!(!queue_upload(&mut server, s, &tx, &mut budget, 7, &stats));
        assert!(budget.exhausted());
        assert_eq!(server.read_ready_len(s), data.len() - cut);
        assert!(!server.peer_eof(s));
        let mut actual = Vec::new();
        for chunk in rx.try_recv().unwrap() {
            actual.extend_from_slice(&chunk);
        }
        let mut budget = TurnBudget::new(data.len());
        assert!(!queue_upload(&mut server, s, &tx, &mut budget, 8, &stats));
        assert!(server.peer_eof(s));
        for chunk in rx.try_recv().unwrap() {
            actual.extend_from_slice(&chunk);
        }
        assert_eq!(actual, data);
        assert!(queue_upload(&mut server, s, &tx, &mut budget, 9, &stats));
        assert!(rx.try_recv().unwrap().is_empty());
        let mut last = Default::default();
        stats.merge_tcp(&mut last, server.stats());
        stats.merge_tcp(&mut last, server.stats());
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.tcp_upload_full, 1);
        assert_eq!(snapshot.tcp_upload_batches, 2);
        assert_eq!(snapshot.tcp_upload_bytes, data.len() as u64);
        assert_eq!(snapshot.tcp_acks_sent, server.stats().acks_sent);
        assert!(snapshot.tcp_acks_sent > 0);
        drop(rx);
        assert!(!upload_ready(&tx, &wanted));
    }

    #[test]
    fn reserved_host_slot_keeps_engine_output_until_capacity_returns() {
        let mut engine = TcpEngine::new(Default::default());
        let src = ([192, 0, 2, 10].into(), 41000);
        let dst = ([192, 0, 2, 20].into(), 443);
        engine.connect(src, dst, 0).unwrap();
        let mut engine = Some(engine);
        let stats = Arc::new(StatsInner::default());
        let (tx, mut rx) = mpsc::channel(1);
        let other = tx.try_reserve().unwrap();
        drain_engine(&mut engine, &tx, &stats);
        assert_eq!(engine.as_ref().unwrap().output_len(), 1);
        assert_eq!(stats.packets_out.load(Ordering::Relaxed), 0);
        drop(other);
        drain_engine(&mut engine, &tx, &stats);
        assert!(!rx.try_recv().unwrap().is_empty());
        assert_eq!(stats.packets_out.load(Ordering::Relaxed), 1);
        assert_eq!(stats.egress_dropped.load(Ordering::Relaxed), 0);
        assert_eq!(engine.as_ref().unwrap().output_bytes(), 0);
        drop(rx);
        engine.as_mut().unwrap().poll(2000);
        assert!(engine.as_ref().unwrap().output_len() > 0);
        drain_engine(&mut engine, &tx, &stats);
        assert_eq!(engine.as_ref().unwrap().output_len(), 0);
        assert_eq!(stats.egress_dropped.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn partial_vectored_writes_preserve_batch_order_before_eof() {
        let (upstream, mut peer) = tokio::io::duplex(3);
        let (tx, rx) = mpsc::channel::<UploadBatch>(UPLOAD_SLOTS);
        let (to_stack, _from_bridge) = mpsc::channel(1);
        let pump = tokio::spawn(bridge_pump(
            Box::pin(upstream),
            rx,
            to_stack,
            Arc::new(StackWake::default()),
            Arc::new(AtomicBool::new(false)),
        ));
        tx.send(vec![b"first".to_vec().into(), b"second".to_vec().into()])
            .await
            .unwrap();
        tx.send(vec![b"last".to_vec().into()]).await.unwrap();
        tx.send(Vec::new()).await.unwrap();
        let mut data = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"firstsecondlast");
        pump.abort();
    }

    /// A blocked stack -> upstream write (upstream not
    /// reading) must not stop upstream -> stack delivery.
    /// The old select!-with-await loop failed this: it sat
    /// in `write_all` and never polled the read branch.
    #[tokio::test]
    async fn blocked_upstream_write_does_not_block_upstream_read() {
        let (upstream, mut peer) = tokio::io::duplex(1024);
        let (to_bridge, from_stack) = mpsc::channel::<UploadBatch>(UPLOAD_SLOTS);
        let (to_stack, mut from_bridge) = mpsc::channel::<FlowMsg>(8);
        let wake = Arc::new(StackWake::default());
        let pump = tokio::spawn(bridge_pump(
            Box::pin(upstream),
            from_stack,
            to_stack,
            wake,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ));
        // 64 KiB into a 1 KiB duplex nobody drains: the
        // writer task blocks inside write_all.
        to_bridge
            .send(vec![vec![0xAB; 64 * 1024].into()])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        peer.write_all(b"hello").await.unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(2), from_bridge.recv())
            .await
            .expect("upstream data delivered despite blocked write")
            .expect("channel open");
        match msg {
            FlowMsg::Data(data) => assert_eq!(data, b"hello"),
            _ => panic!("expected Data"),
        }
        pump.abort();
    }

    /// A full stack channel (client window closed) blocks
    /// the reader task on `send`; stack -> upstream
    /// forwarding must keep flowing meanwhile.
    #[tokio::test]
    async fn blocked_stack_send_does_not_block_stack_forwarding() {
        let (upstream, mut peer) = tokio::io::duplex(64 * 1024);
        let (to_bridge, from_stack) = mpsc::channel::<UploadBatch>(UPLOAD_SLOTS);
        // Capacity 1: first upstream chunk fills it, the
        // second blocks the reader task on send.
        let (to_stack, from_bridge) = mpsc::channel::<FlowMsg>(1);
        let wake = Arc::new(StackWake::default());
        let pump = tokio::spawn(bridge_pump(
            Box::pin(upstream),
            from_stack,
            to_stack,
            wake,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ));
        peer.write_all(b"first").await.unwrap();
        for _ in 0..100 {
            if from_bridge.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(from_bridge.len(), 1, "first chunk queued");
        peer.write_all(b"second").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Reader is now blocked sending "second"; the
        // writer direction must still forward.
        to_bridge.send(vec![b"ping".to_vec().into()]).await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut buf))
            .await
            .expect("stack data forwarded despite blocked reader")
            .unwrap();
        assert_eq!(&buf, b"ping");
        pump.abort();
    }

    /// When the stack loop marks bridge channel space as
    /// wanted (received data behind a full channel, loop
    /// asleep with no deadline), the writer consuming a
    /// chunk must wake it.
    #[tokio::test]
    async fn writer_consumption_wakes_space_wanted_stack() {
        let (upstream, _peer) = tokio::io::duplex(64 * 1024);
        let (to_bridge, from_stack) = mpsc::channel::<UploadBatch>(UPLOAD_SLOTS);
        let (to_stack, _from_bridge) = mpsc::channel::<FlowMsg>(8);
        let wake = Arc::new(StackWake::default());
        let space_wanted = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let pump = tokio::spawn(bridge_pump(
            Box::pin(upstream),
            from_stack,
            to_stack,
            wake.clone(),
            space_wanted.clone(),
        ));
        to_bridge.send(vec![b"data".to_vec().into()]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), wake.notified())
            .await
            .expect("writer woke the stack loop");
        assert!(
            !space_wanted.load(std::sync::atomic::Ordering::Relaxed),
            "flag cleared by writer"
        );
        pump.abort();
    }

    /// Upstream EOF half-closes towards the stack but the
    /// writer keeps forwarding client data until the stack
    /// signals EOF.
    #[tokio::test]
    async fn upstream_eof_half_close_keeps_writer_alive() {
        let (upstream, mut peer) = tokio::io::duplex(64 * 1024);
        let (to_bridge, from_stack) = mpsc::channel::<UploadBatch>(UPLOAD_SLOTS);
        let (to_stack, mut from_bridge) = mpsc::channel::<FlowMsg>(8);
        let wake = Arc::new(StackWake::default());
        let pump = tokio::spawn(bridge_pump(
            Box::pin(upstream),
            from_stack,
            to_stack,
            wake,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ));
        peer.shutdown().await.unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(2), from_bridge.recv())
            .await
            .expect("eof delivered")
            .expect("channel open");
        assert!(matches!(msg, FlowMsg::Eof));
        // Client data still flows upstream after the FIN.
        to_bridge.send(vec![b"late".to_vec().into()]).await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut buf))
            .await
            .expect("writer alive after upstream EOF")
            .unwrap();
        assert_eq!(&buf, b"late");
        // Stack EOF ends the writer (upstream write shutdown
        // is observed as EOF by the peer).
        to_bridge.send(Vec::new()).await.unwrap();
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut byte))
            .await
            .expect("writer shutdown observed")
            .unwrap();
        assert_eq!(n, 0);
        pump.abort();
    }
}

#[cfg(test)]
mod turn_budget_tests {
    use super::{service_order, FlowKey, TurnBudget};
    use std::net::{IpAddr, Ipv4Addr};

    fn key(port: u16) -> FlowKey {
        (
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), port),
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
        )
    }

    #[test]
    fn budget_charges_and_exhausts() {
        let mut budget = TurnBudget::new(100);
        assert!(!budget.exhausted());
        budget.charge(60);
        assert!(!budget.exhausted());
        budget.charge(40);
        assert!(budget.exhausted());
        // Overshoot saturates instead of wrapping.
        budget.charge(usize::MAX);
        assert!(budget.exhausted());
    }

    #[test]
    fn service_order_rotates_and_wraps() {
        let mut keys = vec![key(1), key(2), key(3), key(4)];
        // Cursor past the end wraps.
        let start = service_order(&mut keys, 6);
        assert_eq!(start, 2);
        let ports: Vec<u16> = keys.iter().map(|key| key.0 .1).collect();
        assert_eq!(ports, vec![3, 4, 1, 2]);
        // Next turn starts where the previous one stopped:
        // servicing 2 of 4 advances the cursor by 2, so the
        // deferred flows go first next turn (no flow always
        // consumes the budget first).
        let mut keys = vec![key(1), key(2), key(3), key(4)];
        let start = service_order(&mut keys, start + 2);
        assert_eq!(start, 0);
        let ports: Vec<u16> = keys.iter().map(|key| key.0 .1).collect();
        assert_eq!(ports, vec![1, 2, 3, 4]);
        // Empty key set is a no-op.
        let mut keys: Vec<FlowKey> = Vec::new();
        assert_eq!(service_order(&mut keys, 5), 0);
    }
}
