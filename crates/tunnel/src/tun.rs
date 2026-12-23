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
use common::{
    build_icmp_echo_reply, build_icmp_fragment_time_exceeded, build_icmp_protocol_unreachable,
    build_udp_packet, msg, CoreError, Target,
};
use net::packet_io::{flow_hash, SlabPool};
use netstack::stack::{parse_ip, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use netstack::tcp_engine::{BufferProfile, ConnId, MemoryPressure, TcpEngine, TcpEngineConfig};
use option::TunOptions;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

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
    pub udp_dropped: u64,
    pub udp_forwarded: u64,
    pub udp_rejected: u64,
    pub udp_dns_hijacked: u64,
    pub icmp_echo_requests: u64,
    pub icmp_forwarded: u64,
    pub icmp_dropped: u64,
    pub fragments_dropped: u64,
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
    /// Current host memory pressure: 0 none, 1 warning,
    /// 2 critical (sing-tun MemoryPressure).
    pub memory_pressure: u64,
    /// Live system/mixed TCP NAT sessions (stack_system_nat).
    pub system_nat_sessions: u64,
}

#[derive(Default)]
struct StatsInner {
    packets_in: AtomicU64,
    packets_out: AtomicU64,
    egress_dropped: AtomicU64,
    tcp_flows: AtomicU64,
    tcp_rejected: AtomicU64,
    tcp_dropped_capacity: AtomicU64,
    tcp_evicted: AtomicU64,
    udp_dropped: AtomicU64,
    udp_forwarded: AtomicU64,
    udp_rejected: AtomicU64,
    udp_dns_hijacked: AtomicU64,
    icmp_echo_requests: AtomicU64,
    icmp_forwarded: AtomicU64,
    icmp_dropped: AtomicU64,
    fragments_dropped: AtomicU64,
    fragments_reassembled: AtomicU64,
    queue_count: AtomicU64,
    ingress_batches: AtomicU64,
    ingress_batch_packets: AtomicU64,
    memory_pressure: AtomicU64,
    system_nat_sessions: AtomicU64,
    dispatcher: std::sync::Mutex<Option<std::sync::Weak<FlowDispatcher>>>,
}

impl StatsInner {
    fn snapshot(&self) -> TunStats {
        let dispatcher = self
            .dispatcher
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|weak| weak.upgrade())
            .map(|dispatcher| dispatcher.stats())
            .unwrap_or_default();
        TunStats {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            egress_dropped: self.egress_dropped.load(Ordering::Relaxed),
            tcp_flows: self.tcp_flows.load(Ordering::Relaxed),
            tcp_rejected: self.tcp_rejected.load(Ordering::Relaxed) + dispatcher.rejected_tcp,
            tcp_dropped_capacity: self.tcp_dropped_capacity.load(Ordering::Relaxed),
            tcp_evicted: self.tcp_evicted.load(Ordering::Relaxed),
            udp_dropped: self.udp_dropped.load(Ordering::Relaxed),
            udp_forwarded: self.udp_forwarded.load(Ordering::Relaxed),
            udp_rejected: self.udp_rejected.load(Ordering::Relaxed) + dispatcher.rejected_udp,
            udp_dns_hijacked: self.udp_dns_hijacked.load(Ordering::Relaxed),
            icmp_echo_requests: self.icmp_echo_requests.load(Ordering::Relaxed),
            icmp_forwarded: self.icmp_forwarded.load(Ordering::Relaxed) + dispatcher.icmp_returned,
            icmp_dropped: self.icmp_dropped.load(Ordering::Relaxed)
                + dispatcher.rejected_icmp
                + dispatcher.icmp_write_errors
                + dispatcher.icmp_error_dropped,
            fragments_dropped: self.fragments_dropped.load(Ordering::Relaxed),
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
            memory_pressure: self.memory_pressure.load(Ordering::Relaxed),
            system_nat_sessions: self.system_nat_sessions.load(Ordering::Relaxed),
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

/// Fields whose side effects belong to the host platform
/// (official: `experimental/libbox` `PlatformInterface.OpenTun`
/// receives `TunOptions` and the host applies them, e.g. Android
/// `VpnService.Builder` addRoute/addAllowedApplication/
/// setHttpProxy; `protocol/tun/inbound.go` Start hands them over
/// instead of applying them in-kernel when a platform interface is
/// present). Without a host platform these still error explicitly.
fn host_applied_fields(options: &TunOptions) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |cond: bool, name: &str| {
        if cond {
            out.push(name.to_string());
        }
    };
    push(options.auto_route, "auto_route");
    push(options.strict_route, "strict_route");
    push(!options.route_address.is_empty(), "route_address");
    push(
        !options.route_exclude_address.is_empty(),
        "route_exclude_address",
    );
    push(!options.include_package.is_empty(), "include_package");
    push(!options.exclude_package.is_empty(), "exclude_package");
    push(
        options
            .platform
            .as_ref()
            .and_then(|p| p.http_proxy.as_ref())
            .is_some_and(|p| p.enabled),
        "platform.http_proxy",
    );
    push(options.dns_mode == "native", "dns_mode=native");
    // Linux platform applies these in sing-tun rules()
    // (tun_linux.go); other hosts own them likewise.
    push(options.iproute2_table_index != 0, "iproute2_table_index");
    push(options.iproute2_rule_index != 0, "iproute2_rule_index");
    push(!options.include_interface.is_empty(), "include_interface");
    push(!options.exclude_interface.is_empty(), "exclude_interface");
    push(!options.include_uid.is_empty(), "include_uid");
    push(!options.include_uid_range.is_empty(), "include_uid_range");
    push(!options.exclude_uid.is_empty(), "exclude_uid");
    push(!options.exclude_uid_range.is_empty(), "exclude_uid_range");
    out
}

/// Fields the kernel itself cannot honor yet even with a host
/// platform; setting any of them is a start-time error listing all
/// of them (never silently ignored).
fn unimplemented_platform_fields(options: &TunOptions) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |cond: bool, name: &str| {
        if cond {
            out.push(name.to_string());
        }
    };
    push(options.auto_redirect, "auto_redirect");
    // Sub-fields are inert without auto_redirect (official
    // protocol/tun/inbound.go only consumes marks/nfqueue/
    // fallback index inside the AutoRedirect branch), so they
    // only error together with it.
    if options.auto_redirect {
        push(
            options.auto_redirect_disable_mark_mode,
            "auto_redirect_disable_mark_mode",
        );
        push(
            options.auto_redirect_input_mark != 0,
            "auto_redirect_input_mark",
        );
        push(
            options.auto_redirect_output_mark != 0,
            "auto_redirect_output_mark",
        );
        push(
            options.auto_redirect_reset_mark != 0,
            "auto_redirect_reset_mark",
        );
        push(options.auto_redirect_nfqueue != 0, "auto_redirect_nfqueue");
        push(
            options.auto_redirect_iproute2_fallback_rule_index != 0,
            "auto_redirect_iproute2_fallback_rule_index",
        );
    }
    push(options.netns.is_some(), "netns");
    push(options.multi_queue, "multi_queue");
    push(options.exclude_mptcp, "exclude_mptcp");
    push(!options.route_address_set.is_empty(), "route_address_set");
    push(
        !options.route_exclude_address_set.is_empty(),
        "route_exclude_address_set",
    );
    push(
        !options.include_android_user.is_empty(),
        "include_android_user",
    );
    push(
        !options.include_mac_address.is_empty(),
        "include_mac_address",
    );
    push(
        !options.exclude_mac_address.is_empty(),
        "exclude_mac_address",
    );
    out
}

/// Effective DNS mode (sing-tun `DNSModeOrDefault`).
fn dns_mode(options: &TunOptions) -> &str {
    if options.dns_mode.is_empty() {
        if options.auto_route {
            "hijack"
        } else {
            "disabled"
        }
    } else {
        &options.dns_mode
    }
}

/// DNS hijack addresses (sing-tun `Inet4DNSAddress`/`Inet6DNSAddress`
/// as used by `protocol/tun/inbound.go` StartStateInitialize).
fn dns_hijack_addresses(options: &TunOptions) -> Vec<IpAddr> {
    if dns_mode(options) == "disabled" {
        return Vec::new();
    }
    if !options.dns_address.is_empty() {
        return options
            .dns_address
            .iter()
            .filter_map(|a| a.parse().ok())
            .collect();
    }
    let mut out = Vec::new();
    for want_v6 in [false, true] {
        if let Some(prefix) = options.address.iter().find(|p| p.contains(':') == want_v6) {
            if let Some(next) = next_address_in_prefix(prefix) {
                out.push(next);
            }
        }
    }
    out
}

fn next_address_in_prefix(prefix: &str) -> Option<IpAddr> {
    let (addr, bits) = prefix.split_once('/')?;
    let bits: u32 = bits.parse().ok()?;
    match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            if bits >= 32 {
                return None;
            }
            let next = u32::from(v4).checked_add(1)?;
            let mask = u32::MAX << (32 - bits);
            if next & mask == u32::from(v4) & mask {
                Some(IpAddr::V4(Ipv4Addr::from(next)))
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if bits >= 128 {
                return None;
            }
            let next = u128::from(v6).checked_add(1)?;
            let mask = u128::MAX << (128 - bits);
            if next & mask == u128::from(v6) & mask {
                Some(IpAddr::V6(Ipv6Addr::from(next)))
            } else {
                None
            }
        }
    }
}

/// SERVFAIL response for a hijacked DNS query whose exchange
/// failed or timed out (sing-tun flow_dns.go answers with the
/// router error as SERVFAIL instead of dropping silently).
pub fn dns_servfail(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let mut resp = query[..12].to_vec();
    // QR=1, opcode/RD preserved, RA=1, rcode=SERVFAIL(2).
    resp[2] |= 0x80;
    resp[3] = (resp[3] & 0x70) | 0x80 | 2;
    // Keep question count, drop answer/authority/additional.
    resp[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
    // Append the question section when it parses cleanly.
    let qd = u16::from_be_bytes([query[4], query[5]]) as usize;
    let mut pos = 12usize;
    let mut ok = qd > 0 && qd <= 16;
    for _ in 0..qd {
        loop {
            if pos >= query.len() {
                ok = false;
                break;
            }
            let len = query[pos] as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            if len > 63 || pos + len > query.len() {
                ok = false;
                break;
            }
            pos += len;
        }
        if !ok || pos + 4 > query.len() {
            ok = false;
            break;
        }
        pos += 4;
    }
    if ok {
        resp.extend_from_slice(&query[12..pos]);
    } else {
        resp[4] = 0;
        resp[5] = 0;
    }
    resp
}

/// `name type N` label of the first question, for hijack logs.
fn dns_question_label(query: &[u8]) -> String {
    if query.len() < 12 || u16::from_be_bytes([query[4], query[5]]) == 0 {
        return "<no question>".to_string();
    }
    let mut labels = Vec::new();
    let mut pos = 12usize;
    loop {
        if pos >= query.len() {
            return "<bad question>".to_string();
        }
        let len = query[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > query.len() {
            return "<bad question>".to_string();
        }
        labels.push(String::from_utf8_lossy(&query[pos..pos + len]).into_owned());
        pos += len;
    }
    if pos + 2 > query.len() {
        return "<bad question>".to_string();
    }
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let qtype = match qtype {
        1 => "A".to_string(),
        28 => "AAAA".to_string(),
        5 => "CNAME".to_string(),
        16 => "TXT".to_string(),
        33 => "SRV".to_string(),
        64 => "SVCB".to_string(),
        65 => "HTTPS".to_string(),
        other => format!("type{other}"),
    };
    format!("{} {qtype}", labels.join("."))
}

/// Whether a UDP payload looks like a DNS query (common/sniff
/// dns packet sniffer shape): header + one question name.
#[cfg(test)]
fn looks_like_dns_query(payload: &[u8]) -> bool {
    if payload.len() < 17 {
        return false;
    }
    // QR=0 query, qdcount 1..=16.
    if payload[2] & 0x80 != 0 {
        return false;
    }
    let qd = u16::from_be_bytes([payload[4], payload[5]]);
    if qd == 0 || qd > 16 {
        return false;
    }
    let mut pos = 12usize;
    loop {
        if pos >= payload.len() {
            return false;
        }
        let len = payload[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > payload.len() {
            return false;
        }
        pos += len;
    }
    pos + 4 <= payload.len()
}

/// Bridge -> stack message on a per-flow bounded channel
/// (capacity 8 x 16KiB): a fast upstream with a closed client
/// window blocks its own bridge read (upstream TCP
/// backpressure) instead of growing a shared inbound queue
/// without bound or stalling other flows.
enum FlowMsg {
    Data(Vec<u8>),
    /// Upstream EOF: half-close towards the client (FIN).
    Eof,
    /// Dial/route failure: abort (RST).
    Abort,
}

struct Flow {
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    to_bridge: mpsc::Sender<Vec<u8>>,
    from_bridge: mpsc::Receiver<FlowMsg>,
    inbound: VecDeque<u8>,
    bridge_eof: bool,
    notified_eof: bool,
    /// Own-engine connection id.
    conn: Option<ConnId>,
    /// Device queue / engine index owning this flow
    /// (multi-queue flow hashing, batch 4).
    queue: usize,
    close_write_sent: bool,
    /// Read chunks waiting for bridge channel room (own engine).
    pending_read: VecDeque<Vec<u8>>,
    created: Instant,
    /// Handshake completed; half-open flows expire after the
    /// transitory timeout.
    established: bool,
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
fn send_egress(host_txs: &[mpsc::Sender<Vec<u8>>], packet: Vec<u8>, stats: &Arc<StatsInner>) {
    if packet.is_empty() {
        return;
    }
    let queue = queue_for_packet(&packet, host_txs.len());
    if host_txs[queue].try_send(packet).is_ok() {
        stats.packets_out.fetch_add(1, Ordering::Relaxed);
    } else {
        stats.egress_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

fn drain_engine(
    tcp_engine: &mut Option<TcpEngine>,
    host_tx: &mpsc::Sender<Vec<u8>>,
    stats: &Arc<StatsInner>,
) {
    if let Some(engine) = tcp_engine.as_mut() {
        // Drain only what the egress channel can take; the
        // rest stays queued in the engine for the next loop
        // pass (pending-work keeps the loop hot). try_send
        // into a full channel silently dropped burst tails
        // while the engine counted them in flight — the
        // device bulk-download stall.
        for packet in engine.take_output_up_to(host_tx.capacity()) {
            if host_tx.try_send(packet).is_ok() {
                stats.packets_out.fetch_add(1, Ordering::Relaxed);
            } else {
                stats.egress_dropped.fetch_add(1, Ordering::Relaxed);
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
            Some(PROTO_TCP) => engine.input(&packet, now_ms),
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
    // RouteDecision::HijackDns (rule action) or tun dns hijack address:
    // serve length-framed DNS over the stream (route/route.go
    // HijackDNS; protocol/tun/inbound.go JudgeFlow ActionHijackDNS is
    // UDP-only, TCP to a hijack address is marked ProtocolDNS and
    // routed normally unless a rule hijacks it).
    let decision = engine.route(&target);
    let upstream: common::BoxStream =
        if hijack_dns && matches!(decision, Ok(RouteDecision::HijackDns)) {
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            let engine2 = engine.clone();
            let tag2 = tag.to_string();
            runtime::spawn_scoped(async move {
                if let Err(error) = engine2
                    .handle_hijack_dns(Box::pin(server_side), &tag2)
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
    from_stack: mpsc::Receiver<Vec<u8>>,
    to_stack: mpsc::Sender<FlowMsg>,
    wake: Arc<tokio::sync::Notify>,
    space_wanted: Arc<AtomicBool>,
    hijack_dns: bool,
    verdict: Option<FlowVerdict>,
) {
    let Some(upstream) = dial_upstream(&engine, &tag, src, dst, hijack_dns, verdict).await else {
        let _ = to_stack.send(FlowMsg::Abort).await;
        wake.notify_one();
        return;
    };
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
/// until the stack signals EOF (empty chunk) or the flow
/// is removed (channel closed); a writer error aborts the
/// flow (RST) instead of silently dropping client data.
async fn bridge_pump(
    upstream: common::BoxStream,
    mut from_stack: mpsc::Receiver<Vec<u8>>,
    to_stack: mpsc::Sender<FlowMsg>,
    wake: Arc<tokio::sync::Notify>,
    space_wanted: Arc<AtomicBool>,
) {
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    {
        let to_stack = to_stack.clone();
        let wake = wake.clone();
        runtime::spawn_scoped(async move {
            let mut stack_eof = false;
            while !stack_eof {
                let chunk = from_stack.recv().await;
                // Freed a channel slot: if the stack loop is
                // asleep waiting for bridge channel space
                // (pending_read behind a full to_bridge), wake
                // it. The flag is only set in that state, so
                // the common path costs one atomic swap.
                if space_wanted.swap(false, Ordering::Relaxed) {
                    wake.notify_one();
                }
                match chunk {
                    Some(mut data) if !data.is_empty() => {
                        // Coalesce already-queued chunks into
                        // one upstream write (up to 256 KiB).
                        while data.len() < 256 * 1024 {
                            match from_stack.try_recv() {
                                Ok(more) if !more.is_empty() => data.extend_from_slice(&more),
                                Ok(_) => {
                                    stack_eof = true;
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                        if upstream_write.write_all(&data).await.is_err() {
                            let _ = to_stack.send(FlowMsg::Abort).await;
                            wake.notify_one();
                            return;
                        }
                    }
                    _ => stack_eof = true,
                }
            }
            let _ = upstream_write.shutdown().await;
        });
    }
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match upstream_read.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to_stack
                    .send(FlowMsg::Data(buf[..n].to_vec()))
                    .await
                    .is_err()
                {
                    return;
                }
                wake.notify_one();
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
            engine.log_tagged(
                common::LogLevel::Debug,
                &common::instance_log_tag("inbound", "tun", &tag),
                format!("tun[{tag}] system stack: unknown session with port {nat_port}"),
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
            let mut stream = stream;
            match dial_upstream(&engine, &tag, src, dst, hijack_dns, verdict).await {
                Some(mut upstream) => {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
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
    let mut ingress_rx = if queue_count == 1 {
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
    // protocol/tun/inbound.go MTU default (non-Android/non-NE): 65535.
    let mtu = if options.mtu == 0 {
        65535usize
    } else {
        (options.mtu as usize).min(65535)
    };
    let hijack_addrs = dns_hijack_addresses(&options);
    let local_addrs: Vec<IpAddr> = options
        .address
        .iter()
        .filter_map(|prefix| prefix.split_once('/'))
        .filter_map(|(addr, _)| addr.parse().ok())
        .collect();
    // option/tun.go: udp_timeout default 5m (constant.UDPTimeout),
    // udp_mapping/udp_filtering default endpoint_independent.
    let udp_timeout = options
        .udp_timeout
        .as_deref()
        .and_then(option::parse_duration)
        .unwrap_or(std::time::Duration::from_secs(5 * 60));
    let udp_mapping = adapter::NatBehavior::parse(&options.udp_mapping);
    let udp_filtering = adapter::NatBehavior::parse(&options.udp_filtering);
    let udp_nat_max = options.udp_nat_max;
    // Flow dispatcher in front of the stack (sing-tun
    // flow_dispatch.go): verdict cache/tombstone/NAT for
    // pre-match flow forwarding; accepted flows terminate in
    // the own TCP engine below.
    let dispatcher = FlowDispatcher::new(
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
                TcpEngine::new(TcpEngineConfig {
                    mtu,
                    profile,
                    ..Default::default()
                })
            })
        })
        .collect();
    let mut own_flows: HashMap<FlowKey, Flow> = HashMap::new();
    let mut last_engine_stats = vec![netstack::tcp_engine::TcpEngineStats::default(); queue_count];
    let mut flow_index: HashMap<FlowKey, usize> = HashMap::new();
    let mut fragments = FragmentCache::default();
    let mut last_sweep = Instant::now();
    let wake = Arc::new(tokio::sync::Notify::new());
    // Set by the stack loop when a flow's pending_read (or
    // EOF notice) is stuck behind a full bridge channel;
    // the bridge writer clears it and wakes the loop when
    // it consumes a chunk. Without this the deadline-driven
    // sleep could park that data until an unrelated event.
    let space_wanted = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    // Turn-budget round-robin cursor over own_flows keys,
    // and judged outputs deferred by the per-turn cap.
    let mut service_cursor = 0usize;
    let mut judged_pending: Vec<DispatchOutput> = Vec::new();

    while !stop.load(Ordering::Relaxed) {
        let now_ms = started.elapsed().as_millis() as u64;
        let mut service_deferred = false;
        {
            // Own-engine service: bridge <-> engine per flow,
            // each flow on its hashed queue's engine, under
            // a per-turn byte budget with a rotating start
            // (see TURN_BYTE_BUDGET). Flows deferred by the
            // budget keep the loop hot for the next turn.
            let mut keys: Vec<FlowKey> = own_flows.keys().copied().collect();
            let service_start = service_order(&mut keys, service_cursor);
            let mut budget = TurnBudget::new(TURN_BYTE_BUDGET);
            let mut serviced = 0usize;
            for key in keys {
                if serviced > 0 && budget.exhausted() {
                    service_deferred = true;
                    break;
                }
                serviced += 1;
                let Some(queue) = own_flows.get(&key).map(|flow| flow.queue) else {
                    continue;
                };
                let Some(engine_tcp) = tcp_engines[queue].as_mut() else {
                    continue;
                };
                let Some(flow) = own_flows.get_mut(&key) else {
                    continue;
                };
                let Some(conn) = flow.conn else { continue };
                let mut abort = false;
                // Backpressure: do not drain the bridge channel
                // into an unbounded inbound queue while the
                // engine transmit buffer / peer window is full.
                for _ in 0..16 {
                    if flow.inbound.len() >= 256 * 1024 {
                        break;
                    }
                    match flow.from_bridge.try_recv() {
                        Ok(FlowMsg::Data(data)) => {
                            budget.charge(data.len());
                            flow.inbound.extend(data);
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
                    engine_tcp.abort(conn, now_ms);
                    if let Some(flow) = own_flows.remove(&key) {
                        flow_index.remove(&(flow.src, flow.dst));
                        let _ = flow.to_bridge.try_send(Vec::new());
                    }
                    continue;
                }
                if engine_tcp.is_established(conn) {
                    flow.established = true;
                }
                // Bridge -> engine (bounded by transmit
                // profile; chunk buffer from the slab pool,
                // discarded instead of pooled under pressure).
                while !flow.inbound.is_empty() {
                    let space = engine_tcp.write_space(conn);
                    if space == 0 {
                        break;
                    }
                    let take = flow.inbound.len().min(space).min(256 * 1024);
                    budget.charge(take);
                    let mut chunk = slab.acquire(take);
                    chunk.extend(flow.inbound.drain(..take));
                    let accepted = engine_tcp.write(conn, &chunk, now_ms);
                    let short = accepted < chunk.len();
                    if short {
                        for b in chunk[accepted..].iter().rev() {
                            flow.inbound.push_front(*b);
                        }
                    }
                    slab.release(chunk, current_pressure != MemoryPressure::None);
                    if short {
                        break;
                    }
                }
                if flow.bridge_eof && flow.inbound.is_empty() && !flow.close_write_sent {
                    engine_tcp.close_write(conn, now_ms);
                    flow.close_write_sent = true;
                }
                // Engine -> bridge. Read up to 1 MiB: receive
                // capacity autotuning doubles only when one
                // drain reaches half the capacity, so a 256 KiB
                // read cap froze the advertised window near
                // 1 MiB and capped throughput at window/RTT on
                // high-latency Wi-Fi (device iperf3: 19.7 vs
                // 50.5 Mbps bare). Segment-sized chunks are
                // coalesced to 64 KiB so the bridge does one
                // upstream write per chunk instead of per MSS.
                if flow.pending_read.is_empty() && engine_tcp.read_ready_len(conn) > 0 {
                    let chunks = engine_tcp.read_chunks(conn, 1024 * 1024, now_ms);
                    budget.charge(chunks.iter().map(|chunk| chunk.len()).sum());
                    let mut merged: Vec<u8> = Vec::new();
                    for chunk in chunks {
                        if !merged.is_empty() && merged.len() + chunk.len() > 64 * 1024 {
                            flow.pending_read.push_back(std::mem::take(&mut merged));
                        }
                        merged.extend_from_slice(&chunk);
                    }
                    if !merged.is_empty() {
                        flow.pending_read.push_back(merged);
                    }
                }
                while let Some(chunk) = flow.pending_read.pop_front() {
                    match flow.to_bridge.try_send(chunk) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(chunk)) => {
                            flow.pending_read.push_front(chunk);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                if !flow.notified_eof
                    && engine_tcp.peer_eof(conn)
                    && flow.pending_read.is_empty()
                    && flow.to_bridge.try_send(Vec::new()).is_ok()
                {
                    flow.notified_eof = true;
                }
                let dead = engine_tcp.state(conn).is_none()
                    || engine_tcp.is_reset(conn)
                    || (engine_tcp.state(conn) == Some(netstack::tcp_engine::TcpState::Closed)
                        && flow.notified_eof);
                if dead {
                    engine_tcp.forget(conn);
                    if let Some(flow) = own_flows.remove(&key) {
                        flow_index.remove(&(flow.src, flow.dst));
                        let _ = flow.to_bridge.try_send(Vec::new());
                    }
                }
            }
            service_cursor = service_start + serviced;
            for queue in 0..queue_count {
                if let Some(engine_tcp) = tcp_engines[queue].as_mut() {
                    engine_tcp.poll(now_ms);
                    // Merge engine counters into tun stats.
                    let engine_stats = engine_tcp.stats();
                    stats.tcp_dropped_capacity.fetch_add(
                        engine_stats.syn_dropped_capacity
                            - last_engine_stats[queue].syn_dropped_capacity,
                        Ordering::Relaxed,
                    );
                    stats.tcp_evicted.fetch_add(
                        engine_stats.flows_evicted - last_engine_stats[queue].flows_evicted,
                        Ordering::Relaxed,
                    );
                    last_engine_stats[queue] = engine_stats;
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
                        if let Some(conn) = flow.conn {
                            if let Some(engine_tcp) = tcp_engines[flow.queue].as_mut() {
                                engine_tcp.abort(conn, now_ms);
                            }
                        }
                        flow_index.remove(&(flow.src, flow.dst));
                        let _ = flow.to_bridge.try_send(Vec::new());
                        stats.tcp_evicted.fetch_add(1, Ordering::Relaxed);
                    }
                }
                for first in fragments.sweep() {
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
        if own_flows.values().any(|flow| {
            flow.to_bridge.capacity() == 0
                && (!flow.pending_read.is_empty()
                    || (!flow.notified_eof
                        && flow
                            .conn
                            .map(|conn| {
                                tcp_engines[flow.queue]
                                    .as_ref()
                                    .is_some_and(|engine_tcp| engine_tcp.peer_eof(conn))
                            })
                            .unwrap_or(false)))
        }) {
            space_wanted.store(true, Ordering::Relaxed);
        }
        // Do not sleep while bridge data is waiting for the
        // engine, engine data is waiting for the bridge, or
        // budgeted work was deferred to the next turn.
        let pending = service_deferred
            || !judged_pending.is_empty()
            || own_flows.values().any(|flow| {
                (!flow.inbound.is_empty()
                    && flow
                        .conn
                        .map(|conn| {
                            tcp_engines[flow.queue]
                                .as_ref()
                                .map(|engine_tcp| engine_tcp.write_space(conn) > 0)
                                .unwrap_or(false)
                        })
                        .unwrap_or(false))
                    || (!flow.pending_read.is_empty() && flow.to_bridge.capacity() > 0)
            });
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
        // Sleep until the next real deadline, not on a fixed
        // 100ms cadence: the earliest engine timer (RTO /
        // delayed ACK / pacing / keepalive / ...), or the
        // 1s sweep gate while sweepable state exists (flows,
        // fragments, dispatcher entries, system NAT, memory
        // pressure source, untrimmed idle buffers). With no
        // deadline at all the loop sleeps until ingress,
        // judged outputs, a bridge wake, or egress capacity
        // — an idle TUN costs no periodic wakeups. Shutdown
        // aborts the task, so no stop poll is needed.
        let sweepable = !own_flows.is_empty()
            || !fragments.sets.is_empty()
            || dispatcher.has_sweepable_state()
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
            let sweep_delay = sweepable
                .then(|| std::time::Duration::from_secs(1).saturating_sub(last_sweep.elapsed()));
            match (engine_delay, sweep_delay) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        };
        tokio::select! {
            biased;
            packet = ingress_rx.recv() => {
                let Some(first) = packet else { break };
                // Packet-IO batch (sing-tun readBurst /
                // profile readBatch): drain up to read_batch
                // already-queued packets and dispatch them
                // before servicing engines again, instead of
                // one select wakeup per packet.
                batch_buffers.clear();
                batch_buffers.push(first);
                while batch_buffers.len() < profile_params.read_batch {
                    match ingress_rx.try_recv() {
                        Ok(packet) => batch_buffers.push(packet),
                        Err(_) => break,
                    }
                }
                stats.ingress_batches.fetch_add(1, Ordering::Relaxed);
                stats
                    .ingress_batch_packets
                    .fetch_add(batch_buffers.len() as u64, Ordering::Relaxed);
                last_ingress = Instant::now();
                for packet in batch_buffers.drain(..) {
                    stats.packets_in.fetch_add(1, Ordering::Relaxed);
                    handle_packet(
                        &engine, &tag, packet, &hijack_addrs, &local_addrs,
                        &mut tcp_engines,
                        &mut own_flows, now_ms, &mut flow_index,
                        &mut fragments, &wake, &space_wanted, &host_txs, &stats,
                        udp_timeout, udp_mapping, udp_filtering, udp_nat_max,
                        &dispatcher, &judged_tx, &stack_runtime,
                    ).await;
                }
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
                    Some(delay) => tokio::time::sleep(delay).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
}

/// RFC 1071 checksum; a buffer carrying a valid checksum
/// field folds to 0.
fn packet_checksum(data: &[u8]) -> u16 {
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

fn transport_checksum_valid(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> bool {
    // Sum pseudo-header and segment in place; building a
    // concatenated Vec copied every ingress payload.
    let mut pseudo = [0u8; 40];
    let pseudo_len = match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            pseudo[..4].copy_from_slice(&src.octets());
            pseudo[4..8].copy_from_slice(&dst.octets());
            pseudo[9] = protocol;
            pseudo[10..12].copy_from_slice(&(segment.len() as u16).to_be_bytes());
            12
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            pseudo[..16].copy_from_slice(&src.octets());
            pseudo[16..32].copy_from_slice(&dst.octets());
            pseudo[32..36].copy_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo[39] = protocol;
            40
        }
        _ => return false,
    };
    checksum_sum(&pseudo[..pseudo_len], segment) == 0xffff
}

/// Ones-complement sum over two slices without copying
/// (pseudo-header length is always even).
fn checksum_sum(a: &[u8], b: &[u8]) -> u16 {
    fn add(sum: &mut u32, data: &[u8]) {
        let (chunks, remainder) = data.as_chunks::<2>();
        for chunk in chunks {
            *sum += u16::from_be_bytes(*chunk) as u32;
        }
        if let Some(&last) = remainder.first() {
            *sum += (last as u32) << 8;
        }
    }
    let mut sum: u32 = 0;
    add(&mut sum, a);
    add(&mut sum, b);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Validate one ingress packet before dispatch and trim it to
/// its IP total/payload length (and UDP length). `None` drops
/// the packet. Fragmented packets never reach here (counted
/// and dropped by the caller), so transport checksums are
/// always over a complete segment.
fn validate_ingress_packet(
    mut packet: Vec<u8>,
    parsed: &netstack::stack::ParsedPacket,
    stats: &Arc<StatsInner>,
) -> Option<Vec<u8>> {
    let header_len = parsed.payload_offset;
    let total_len = match parsed.src {
        IpAddr::V4(_) => {
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < header_len
                || total > packet.len()
                || packet_checksum(&packet[..header_len]) != 0
            {
                return None;
            }
            total
        }
        IpAddr::V6(_) => {
            // Payload length counts extension headers too, so it
            // is relative to the fixed 40-byte header, not to
            // the upper-layer offset.
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total = parsed.ip_header_len + payload_len;
            if total < header_len || total > packet.len() {
                return None;
            }
            total
        }
    };
    packet.truncate(total_len);
    let payload = &packet[header_len..];
    let valid = match parsed.protocol {
        PROTO_TCP => {
            payload.len() >= 20
                && {
                    let data_offset = (payload[12] >> 4) as usize * 4;
                    (20..=payload.len()).contains(&data_offset)
                }
                // Port 0 is reserved (RFC 6335): never create a
                // flow dialing or answering port 0.
                && u16::from_be_bytes([payload[0], payload[1]]) != 0
                && u16::from_be_bytes([payload[2], payload[3]]) != 0
                && transport_checksum_valid(parsed.src, parsed.dst, PROTO_TCP, payload)
        }
        PROTO_UDP => {
            let udp_len = if payload.len() >= 8 {
                u16::from_be_bytes([payload[4], payload[5]]) as usize
            } else {
                0
            };
            let ports_ok = payload.len() >= 8
                && u16::from_be_bytes([payload[0], payload[1]]) != 0
                && u16::from_be_bytes([payload[2], payload[3]]) != 0;
            let checksum_ok = if ports_ok && (8..=payload.len()).contains(&udp_len) {
                let segment = &payload[..udp_len];
                let stored = u16::from_be_bytes([segment[6], segment[7]]);
                // Zero checksum: legal for IPv4 (RFC 768),
                // invalid for IPv6 (RFC 8200 section 8.1).
                if stored == 0 {
                    parsed.src.is_ipv4()
                } else {
                    transport_checksum_valid(parsed.src, parsed.dst, PROTO_UDP, segment)
                }
            } else {
                false
            };
            if checksum_ok {
                packet.truncate(header_len + udp_len);
            }
            checksum_ok
        }
        // Echo requests need the full 8-byte header
        // (id/sequence) and code 0; other ICMP types keep the
        // 4-byte minimum so e.g. Packet Too Big still reaches
        // the stack for PMTU.
        PROTO_ICMPV4 => {
            parsed.src.is_ipv4()
                && payload.len() >= 4
                && (payload[0] != 8 || (payload.len() >= 8 && payload[1] == 0))
                && packet_checksum(payload) == 0
        }
        PROTO_ICMPV6 => {
            parsed.src.is_ipv6()
                && payload.len() >= 4
                && (payload[0] != 128 || (payload.len() >= 8 && payload[1] == 0))
                && transport_checksum_valid(parsed.src, parsed.dst, PROTO_ICMPV6, payload)
        }
        _ => true,
    };
    if !valid {
        if parsed.protocol == PROTO_UDP {
            stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
        }
        return None;
    }
    Some(packet)
}

/// Bounded IP fragment reassembly (sing-tun
/// `flow_fragment.go`). IPv4 fragments always; IPv6 with the
/// Fragment header anywhere in the extension chain (the
/// unfragmentable part is preserved, RFC 8200 section 4.5).
/// Overlap discards the whole set (RFC 8200 section
/// 4.5); incomplete sets expire after 30s (Linux
/// ipfrag_time). Caps bound memory under fragment floods:
/// 256 sets, 64KiB reassembled payload each.
#[derive(Default)]
struct FragmentCache {
    sets: HashMap<FragKey, FragSet>,
}

type FragKey = (IpAddr, IpAddr, u32, u8);

struct FragSet {
    created: Instant,
    /// First fragment's IP header (v4) / unfragmentable part
    /// (v6 fixed header + extension headers before the
    /// Fragment header, next-header already relinked),
    /// patched on completion.
    header: Vec<u8>,
    /// Whole offset-0 fragment packet, for the ICMP
    /// time-exceeded quote when the set times out.
    first_fragment: Option<Vec<u8>>,
    /// (offset, data) pieces, non-overlapping.
    pieces: Vec<(usize, Vec<u8>)>,
    total: Option<usize>,
    bytes: usize,
}

const FRAG_MAX_SETS: usize = 256;
const FRAG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl FragmentCache {
    /// Expire incomplete sets; returns the held first
    /// fragments of expired sets so the caller can answer
    /// ICMP time-exceeded (fragment reassembly, RFC 8200
    /// section 4.5 / RFC 792 type 11 code 1). Sets without
    /// their first fragment expire silently.
    fn sweep(&mut self) -> Vec<Vec<u8>> {
        let mut expired_first = Vec::new();
        self.sets.retain(|_, set| {
            if set.created.elapsed() < FRAG_TIMEOUT {
                true
            } else {
                if let Some(first) = set.first_fragment.take() {
                    expired_first.push(first);
                }
                false
            }
        });
        expired_first
    }

    /// Feed one fragmented packet; `Some(packet)` when the set
    /// completes. `None` = held, overlap, or unsupported.
    fn push(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let (key, header, offset, more, data) = parse_fragment(packet)?;
        if data.is_empty() || offset + data.len() > 65535 {
            return None;
        }
        // Non-final fragments carry a multiple of 8 bytes
        // (RFC 791 / RFC 8200 section 4.5).
        if more && data.len() % 8 != 0 {
            return None;
        }
        if !self.sets.contains_key(&key) && self.sets.len() >= FRAG_MAX_SETS {
            self.sweep();
            if self.sets.len() >= FRAG_MAX_SETS {
                return None;
            }
        }
        let end = offset + data.len();
        let set = self.sets.entry(key).or_insert_with(|| FragSet {
            created: Instant::now(),
            header: Vec::new(),
            first_fragment: None,
            pieces: Vec::new(),
            total: None,
            bytes: 0,
        });
        // A piece beyond the declared final length, or a final
        // fragment that contradicts an earlier total / leaves
        // already-held pieces beyond it, poisons the set. Byte
        // count alone is not coverage: pieces [0..16, 24..32,
        // 32..40] sum to a declared total of 32 but would write
        // past the reassembly buffer.
        let declared_total = if more {
            set.total
        } else {
            match set.total {
                Some(existing) if existing != end => {
                    self.sets.remove(&key);
                    return None;
                }
                _ => Some(end),
            }
        };
        if declared_total.is_some_and(|total| {
            end > total
                || set
                    .pieces
                    .iter()
                    .any(|(piece_offset, piece)| piece_offset + piece.len() > total)
        }) {
            self.sets.remove(&key);
            return None;
        }
        if offset == 0 {
            set.header = header;
            set.first_fragment = Some(packet.to_vec());
        }
        if !more {
            set.total = Some(end);
        }
        // Overlap (including exact retransmit of a piece with
        // different bytes) discards the set.
        for (piece_offset, piece) in &set.pieces {
            if offset < piece_offset + piece.len() && *piece_offset < offset + data.len() {
                if *piece_offset == offset && piece.as_slice() == data {
                    return None; // exact duplicate: keep waiting
                }
                self.sets.remove(&key);
                return None;
            }
        }
        set.bytes += data.len();
        if set.bytes > 65535 {
            self.sets.remove(&key);
            return None;
        }
        set.pieces.push((offset, data.to_vec()));
        let total = set.total?;
        if set.bytes != total || set.header.is_empty() {
            return None;
        }
        // Reassembly requires exact continuous coverage of
        // [0, total), not merely a matching byte sum, and the
        // patched length fields must not truncate.
        let mut ranges: Vec<(usize, usize)> = set
            .pieces
            .iter()
            .map(|(piece_offset, piece)| (*piece_offset, piece_offset + piece.len()))
            .collect();
        ranges.sort_unstable();
        let mut covered = 0usize;
        for (start, end) in ranges {
            if start != covered || end > total {
                self.sets.remove(&key);
                return None;
            }
            covered = end;
        }
        if covered != total {
            return None;
        }
        let header_len = set.header.len();
        let length_fits = match key.0 {
            IpAddr::V4(_) => header_len.checked_add(total).is_some_and(|n| n <= 65535),
            IpAddr::V6(_) => (header_len - 40) + total <= 65535,
        };
        if !length_fits {
            self.sets.remove(&key);
            return None;
        }
        let set = self.sets.remove(&key)?;
        let mut payload = vec![0u8; total];
        for (piece_offset, piece) in &set.pieces {
            payload[*piece_offset..*piece_offset + piece.len()].copy_from_slice(piece);
        }
        let mut out = set.header;
        match key.0 {
            IpAddr::V4(_) => {
                let total_len = out.len() + total;
                out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                // Clear MF + fragment offset, keep DF/reserved.
                let field = u16::from_be_bytes([out[6], out[7]]) & 0x8000;
                out[6..8].copy_from_slice(&field.to_be_bytes());
                out[10..12].copy_from_slice(&[0, 0]);
                let header_len = out.len();
                let sum = packet_checksum(&out[..header_len]);
                out[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            IpAddr::V6(_) => {
                // Payload length covers the unfragmentable
                // extension headers kept in the template plus
                // the reassembled fragmentable part; the
                // next-header chain was relinked at parse time.
                let payload_len = (out.len() - 40) + total;
                out[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            }
        }
        out.extend_from_slice(&payload);
        Some(out)
    }
}

/// (key, header template, offset, more-fragments, data)
#[allow(clippy::type_complexity)]
fn parse_fragment(packet: &[u8]) -> Option<(FragKey, Vec<u8>, usize, bool, &[u8])> {
    match packet.first()? >> 4 {
        4 => {
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < ihl || total > packet.len() {
                return None;
            }
            let field = u16::from_be_bytes([packet[6], packet[7]]);
            let more = field & 0x2000 != 0;
            let offset = (field & 0x1fff) as usize * 8;
            let src = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            let id = u16::from_be_bytes([packet[4], packet[5]]) as u32;
            Some((
                (src, dst, id, packet[9]),
                packet[..ihl].to_vec(),
                offset,
                more,
                &packet[ihl..total],
            ))
        }
        6 => {
            // Walk the extension chain to the Fragment header
            // (RFC 8200 section 4.5): the unfragmentable part
            // is the fixed header plus every extension header
            // before it (Hop-by-Hop, Destination Options,
            // Routing, AH); the fragmentable part follows the
            // Fragment header. The header template keeps the
            // unfragmentable part with the preceding
            // next-header field relinked to the Fragment
            // header's next-header, so reassembly is template
            // + concatenated fragmentable parts.
            if packet.len() < 48 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total = 40 + payload_len;
            if total > packet.len() {
                return None;
            }
            let mut protocol = packet[6];
            let mut offset = 40usize;
            // Offset of the next-header field naming `protocol`.
            let mut next_header_field = 6usize;
            let (frag_offset, frag_next) = loop {
                if protocol == 44 {
                    break (offset, *packet.get(offset)?);
                }
                let header_len = match protocol {
                    0 | 43 | 60 => ((*packet.get(offset + 1)? as usize) + 1) * 8,
                    51 => ((*packet.get(offset + 1)? as usize) + 2) * 4,
                    _ => return None,
                };
                let next = *packet.get(offset)?;
                next_header_field = offset;
                offset = offset.checked_add(header_len)?;
                if offset + 8 > total {
                    return None;
                }
                protocol = next;
            };
            if frag_offset + 8 > total {
                return None;
            }
            let field = u16::from_be_bytes([packet[frag_offset + 2], packet[frag_offset + 3]]);
            let more = field & 0x0001 != 0;
            let offset = ((field >> 3) & 0x1fff) as usize * 8;
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            let id = u32::from_be_bytes([
                packet[frag_offset + 4],
                packet[frag_offset + 5],
                packet[frag_offset + 6],
                packet[frag_offset + 7],
            ]);
            let mut header = packet[..frag_offset].to_vec();
            header[next_header_field] = frag_next;
            Some((
                (
                    IpAddr::V6(Ipv6Addr::from(src)),
                    IpAddr::V6(Ipv6Addr::from(dst)),
                    id,
                    frag_next,
                ),
                header,
                offset,
                more,
                &packet[frag_offset + 8..total],
            ))
        }
        _ => None,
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
    wake: &Arc<tokio::sync::Notify>,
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
        return;
    };
    let packet = if parsed.fragmented {
        match fragments.push(&packet) {
            Some(reassembled) => {
                stats.fragments_reassembled.fetch_add(1, Ordering::Relaxed);
                let Some(reparsed) = parse_ip(&reassembled) else {
                    stats.fragments_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                parsed = reparsed;
                reassembled
            }
            None => {
                stats.fragments_dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    } else {
        packet
    };
    let Some(packet) = validate_ingress_packet(packet, &parsed, stats) else {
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
        if flow_index.contains_key(&((parsed.src, src_port), (parsed.dst, dst_port))) {
            if stack_runtime.system.is_some() {
                stack_runtime.system_forward(packet, &parsed, None, false, host_txs, stats);
            } else {
                stack_ingress(tcp_engines, packet, now_ms, host_txs, stats);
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
    wake: &Arc<tokio::sync::Notify>,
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
                    if !flow_index.contains_key(&key) {
                        let conn = tcp_engines[queue]
                            .as_mut()
                            .and_then(|engine_tcp| engine_tcp.accept_syn(&packet, now_ms));
                        drain_engine(&mut tcp_engines[queue], &host_txs[queue], stats);
                        let Some(conn) = conn else {
                            // Capacity: SYN dropped silently
                            // (counted in engine stats).
                            continue;
                        };
                        let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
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
                                bridge_eof: false,
                                notified_eof: false,
                                conn: Some(conn),
                                queue,
                                close_write_sent: false,
                                pending_read: VecDeque::new(),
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
                stats.udp_dns_hijacked.fetch_add(1, Ordering::Relaxed);
                let engine = engine.clone();
                let tag = tag.to_string();
                let host_txs = host_txs.to_vec();
                let stats = stats.clone();
                let query = payload[8..].to_vec();
                let (dst_ip, src_ip) = (parsed.dst, parsed.src);
                runtime::spawn_scoped(async move {
                    let bound = engine.dns_hijack_timeout();
                    let question = dns_question_label(&query);
                    let resp = match tokio::time::timeout(
                        bound,
                        engine.dns_exchange_raw(&query, &tag),
                    )
                    .await
                    {
                        Ok(Ok(resp)) => resp,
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
                runtime::spawn_scoped(async move {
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
                    } else {
                        stats.icmp_forwarded.fetch_add(1, Ordering::Relaxed);
                        send_egress(host_txs, reply, stats);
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
                            stats.icmp_forwarded.fetch_add(1, Ordering::Relaxed);
                            send_egress(&host_txs, reply, &stats);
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
    let mut unimplemented: Vec<String> = unimplemented_platform_fields(&options)
        .into_iter()
        .filter(|field| {
            !handled_fields
                .iter()
                .any(|handled| field == handled || field.starts_with(&format!("{handled} ")))
        })
        .collect();
    if !host_applied {
        for field in host_applied_fields(&options) {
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
        packet.extend_from_slice(&[10, 0, 0, 2]);
        packet.extend_from_slice(&[10, 0, 0, 3]);
        let sum = super::packet_checksum(&packet);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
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
mod bridge_pump_tests {
    use super::{bridge_pump, FlowMsg};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    /// A blocked stack -> upstream write (upstream not
    /// reading) must not stop upstream -> stack delivery.
    /// The old select!-with-await loop failed this: it sat
    /// in `write_all` and never polled the read branch.
    #[tokio::test]
    async fn blocked_upstream_write_does_not_block_upstream_read() {
        let (upstream, mut peer) = tokio::io::duplex(1024);
        let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
        let (to_stack, mut from_bridge) = mpsc::channel::<FlowMsg>(8);
        let wake = Arc::new(tokio::sync::Notify::new());
        let pump = tokio::spawn(bridge_pump(
            Box::pin(upstream),
            from_stack,
            to_stack,
            wake,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ));
        // 64 KiB into a 1 KiB duplex nobody drains: the
        // writer task blocks inside write_all.
        to_bridge.send(vec![0xAB; 64 * 1024]).await.unwrap();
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
        let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
        // Capacity 1: first upstream chunk fills it, the
        // second blocks the reader task on send.
        let (to_stack, from_bridge) = mpsc::channel::<FlowMsg>(1);
        let wake = Arc::new(tokio::sync::Notify::new());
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
        to_bridge.send(b"ping".to_vec()).await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut buf))
            .await
            .expect("stack data forwarded despite blocked reader")
            .unwrap();
        assert_eq!(&buf, b"ping");
        pump.abort();
    }

    /// When the stack loop marks bridge channel space as
    /// wanted (pending_read behind a full channel, loop
    /// asleep with no deadline), the writer consuming a
    /// chunk must wake it.
    #[tokio::test]
    async fn writer_consumption_wakes_space_wanted_stack() {
        let (upstream, _peer) = tokio::io::duplex(64 * 1024);
        let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
        let (to_stack, _from_bridge) = mpsc::channel::<FlowMsg>(8);
        let wake = Arc::new(tokio::sync::Notify::new());
        let space_wanted = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let pump = tokio::spawn(bridge_pump(
            Box::pin(upstream),
            from_stack,
            to_stack,
            wake.clone(),
            space_wanted.clone(),
        ));
        to_bridge.send(b"data".to_vec()).await.unwrap();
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
        let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
        let (to_stack, mut from_bridge) = mpsc::channel::<FlowMsg>(8);
        let wake = Arc::new(tokio::sync::Notify::new());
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
        to_bridge.send(b"late".to_vec()).await.unwrap();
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
