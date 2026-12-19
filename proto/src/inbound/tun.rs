//! TUN inbound: host packet channel + userspace TCP/IP stack.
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
//! Userspace stack choice: `smoltcp` (generic crates.io library) with
//! `any_ip` enabled, so one listening socket per intercepted flow can
//! accept SYNs addressed to arbitrary destinations, with proper TCP
//! retransmission/window handling instead of a hand-rolled subset.
//! It runs in a single poll task bridged to the async engine by
//! channels; that is the main structural deviation from sing-tun.
//!
//! Explicit deviations / unimplemented (error, never silent):
//! - Only stack ""/"go" (userspace). "system"/"gvisor"/"mixed" error
//!   at start (official falls back when built without gVisor; we do
//!   not silently change stack semantics).
//! - Platform side effects split in two: host-applied fields
//!   (auto_route, strict_route, route_address,
//!   route_exclude_address, include/exclude_package, platform
//!   http_proxy, dns_mode "native") are handed to the host through
//!   [`TunPlatform::open_tun`] exactly like libbox `OpenTun`
//!   (host applies them, e.g. VpnService.Builder); starting a tun
//!   without a host platform while any is set is a start-time error
//!   naming them as host-owned. Kernel-unimplemented fields
//!   (auto_redirect +marks/nfqueue/fallback index, iproute2 indices,
//!   netns, multi_queue, exclude_mptcp, loopback_address,
//!   route_address_set/route_exclude_address_set, include/exclude
//!   interface/uid/uid_range/android_user/mac) error at start
//!   listing all of them, host or not. The host owns interface
//!   creation (Android VpnService / desktop TUN fd) and hands us a
//!   packet channel via [`TunPlatform`] or `start_tun`;
//!   `interface_name` is passed to the platform, informational here.
//! - Non-DNS UDP is NATed through the engine UDP session table
//!   (sing-tun udp_nat.go mapping/filtering semantics,
//!   udp_nat_max cap, udp_timeout default 5m); see `udp.rs` for
//!   deviations (no egress-interface classify, no domain
//!   unmapping). Unparseable UDP is dropped and counted in
//!   [`TunStats::udp_dropped`].
//! - ICMP echo is answered locally by the stack instead of being
//!   forwarded to the destination through a ping socket
//!   (sing-tun `ping/destination.go`); it proves stack reachability,
//!   not destination reachability. A route reject rule matching the
//!   echo (network `icmp`) is honored first: method `default`
//!   answers ICMP host-unreachable, `drop` discards, `reply`
//!   answers the echo reply (option/rule_action.go reject).
//! - Route reject on tun flows (JudgeFlow): TCP method `default`
//!   (and `reply`, which is ICMP-only upstream) leaves the SYN to
//!   the stack, which answers RST; `drop` discards the SYN
//!   silently. UDP `default` answers ICMP port-unreachable,
//!   `drop` discards. Non-tun inbounds just close, as upstream.
//! - Fragmented IP packets are dropped and counted, including
//!   IPv6 Fragment headers behind other extension headers
//!   (extension chains are walked to the upper layer).
//! - Ingress packets are validated before dispatch (IP total/
//!   payload length and IPv4 header checksum, TCP data offset
//!   and checksum, UDP length and checksum — zero checksum
//!   accepted for IPv4 only, per RFC 768/8200 — ICMP checksum);
//!   malformed packets are dropped, UDP ones counted in
//!   [`TunStats::udp_dropped`]. The smoltcp device advertises
//!   TX-only checksum offload, so without this the stack and
//!   the UDP NAT path would accept corrupt packets.
//! - `address` must be non-empty (the stack needs interface
//!   addresses; official defers this to the platform interface).

use adapter::{DialContext, PacketChannel, RouteDecision};
use common::{
    build_icmp_echo_reply, build_icmp_unreachable, build_udp_packet, msg, CoreError, Target,
};
use option::TunOptions;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use transport::stack::{parse_ip, QueueDevice, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};

pub use adapter::PacketChannel as TunPacketChannel;

pub fn packet_channel_from_fd(fd: std::os::fd::RawFd) -> PacketChannel {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    let (host, kernel) = PacketChannel::pair();
    let PacketChannel {
        tx,
        mut rx,
        close_guard: _,
    } = kernel;
    // SAFETY: caller transfers ownership of a valid TUN fd.
    let mut read_half = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut write_half = match read_half.try_clone() {
        Ok(f) => f,
        Err(_) => return host,
    };
    std::thread::spawn(move || {
        use std::os::fd::AsRawFd;
        let mut buf = vec![0u8; 65535];
        // Poll with a timeout instead of one blocking read: on
        // stop the tun task is aborted and the host channel ends
        // drop, but a reader blocked in read() on an idle VPN fd
        // never noticed, leaking the thread and keeping the dup
        // fd (and thus the VPN interface) alive across every
        // reload/restart. tx.is_closed() is the stop signal.
        loop {
            if tx.is_closed() {
                break;
            }
            let mut pfd = libc::pollfd {
                fd: read_half.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pfd is a valid pollfd for the owned fd.
            let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
            if rc < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if rc == 0 {
                continue;
            }
            if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                && pfd.revents & libc::POLLIN == 0
            {
                break;
            }
            match read_half.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        // Dropping read_half closes the kernel's dup of the VPN
        // fd; the host closes its original separately.
    });
    std::thread::spawn(move || {
        while let Some(packet) = rx.blocking_recv() {
            if write_half.write_all(&packet).is_err() {
                break;
            }
        }
    });
    host
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TunStats {
    pub packets_in: u64,
    pub packets_out: u64,
    pub tcp_flows: u64,
    pub tcp_rejected: u64,
    pub udp_dropped: u64,
    pub udp_forwarded: u64,
    pub udp_rejected: u64,
    pub udp_dns_hijacked: u64,
    pub icmp_echo_requests: u64,
    pub fragments_dropped: u64,
}

#[derive(Default)]
struct StatsInner {
    packets_in: AtomicU64,
    packets_out: AtomicU64,
    tcp_flows: AtomicU64,
    tcp_rejected: AtomicU64,
    udp_dropped: AtomicU64,
    udp_forwarded: AtomicU64,
    udp_rejected: AtomicU64,
    udp_dns_hijacked: AtomicU64,
    icmp_echo_requests: AtomicU64,
    fragments_dropped: AtomicU64,
}

impl StatsInner {
    fn snapshot(&self) -> TunStats {
        TunStats {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            tcp_flows: self.tcp_flows.load(Ordering::Relaxed),
            tcp_rejected: self.tcp_rejected.load(Ordering::Relaxed),
            udp_dropped: self.udp_dropped.load(Ordering::Relaxed),
            udp_forwarded: self.udp_forwarded.load(Ordering::Relaxed),
            udp_rejected: self.udp_rejected.load(Ordering::Relaxed),
            udp_dns_hijacked: self.udp_dns_hijacked.load(Ordering::Relaxed),
            icmp_echo_requests: self.icmp_echo_requests.load(Ordering::Relaxed),
            fragments_dropped: self.fragments_dropped.load(Ordering::Relaxed),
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
    push(
        matches!(options.stack.as_str(), "system" | "gvisor" | "mixed"),
        &format!("stack={} (only \"\"/\"go\" userspace stack)", options.stack),
    );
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
    push(!options.loopback_address.is_empty(), "loopback_address");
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

enum FlowMsg {
    Data(SocketHandle, Vec<u8>),
    /// Upstream EOF: half-close towards the client (FIN).
    Eof(SocketHandle),
    /// Dial/route failure: abort (RST).
    Abort(SocketHandle),
}

struct Flow {
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    to_bridge: mpsc::Sender<Vec<u8>>,
    inbound: VecDeque<u8>,
    bridge_eof: bool,
    notified_eof: bool,
}

#[allow(clippy::too_many_arguments)]
async fn bridge_flow(
    engine: Arc<dyn DialContext>,
    tag: String,
    handle: SocketHandle,
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    mut from_stack: mpsc::Receiver<Vec<u8>>,
    to_stack: mpsc::Sender<FlowMsg>,
    hijack_dns: bool,
) {
    let target = Target {
        host: dst.0.to_string(),
        port: dst.1,
        network: "tcp".into(),
        inbound: tag.clone(),
        meta: common::TargetMeta {
            source_ip: Some(src.0),
            source_port: Some(src.1),
            // protocol/tun/inbound.go JudgeFlow: TCP to a DNS
            // hijack address / port 53 is marked ProtocolDNS so
            // protocol:dns rules match without stream sniffing.
            protocol: (hijack_dns || dst.1 == 53).then(|| "dns".to_string()),
            ..Default::default()
        },
    };
    // RouteDecision::HijackDns (rule action) or tun dns hijack address:
    // serve length-framed DNS over the stream (route/route.go
    // HijackDNS; protocol/tun/inbound.go JudgeFlow ActionHijackDNS is
    // UDP-only, TCP to a hijack address is marked ProtocolDNS and
    // routed normally unless a rule hijacks it).
    let decision = engine.route(&target);
    let mut upstream: common::BoxStream =
        if hijack_dns && matches!(decision, Ok(RouteDecision::HijackDns)) {
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            let engine2 = engine.clone();
            let tag2 = tag.clone();
            tokio::spawn(async move {
                if let Err(error) = engine2
                    .handle_hijack_dns(Box::pin(server_side), &tag2)
                    .await
                {
                    engine2.log(
                        common::LogLevel::Warn,
                        format!("tun[{tag2}] hijack-dns tcp failed: {error}"),
                    );
                }
            });
            Box::pin(client_side)
        } else if engine.processing_wants(&target) {
            // SBR deep processing for tun flows: hand the flow
            // stream to the processing engine (MitM/rewrite/
            // scripts); unconsumed flows dial normally.
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            let engine2 = engine.clone();
            let target2 = target.clone();
            tokio::spawn(async move {
                match engine2
                    .handle_tcp(Box::pin(server_side), &target2, Vec::new())
                    .await
                {
                    Ok(Some((mut stream, prefix))) => match engine2.dial(&target2).await {
                        Ok(mut upstream) => {
                            if !prefix.is_empty() {
                                let _ = upstream.write_all(&prefix).await;
                            }
                            if let Err(error) =
                                tokio::io::copy_bidirectional(&mut stream, &mut upstream).await
                            {
                                engine2.log(
                                    common::LogLevel::Debug,
                                    format!(
                                        "tun[{}] tcp {}:{} relay ended: {error}",
                                        target2.inbound, target2.host, target2.port
                                    ),
                                );
                            }
                        }
                        Err(error) => engine2.log(
                            common::LogLevel::Warn,
                            format!(
                                "tun[{}] tcp dial {}:{} failed: {error}",
                                target2.inbound, target2.host, target2.port
                            ),
                        ),
                    },
                    Ok(None) => {}
                    Err(error) => engine2.log(
                        common::LogLevel::Warn,
                        format!(
                            "tun[{}] tcp processing {}:{} failed: {error}",
                            target2.inbound, target2.host, target2.port
                        ),
                    ),
                }
            });
            Box::pin(client_side)
        } else {
            match engine.dial(&target).await {
                Ok(stream) => stream,
                Err(error) => {
                    engine.log(
                        common::LogLevel::Warn,
                        format!(
                            "tun[{tag}] tcp dial {}:{} failed: {error}",
                            target.host, target.port
                        ),
                    );
                    let _ = to_stack.send(FlowMsg::Abort(handle)).await;
                    return;
                }
            }
        };
    let mut buf = vec![0u8; 16 * 1024];
    let mut stack_eof = false;
    let mut upstream_eof = false;
    while !upstream_eof {
        tokio::select! {
            chunk = from_stack.recv(), if !stack_eof => {
                match chunk {
                    Some(data) if !data.is_empty() => {
                        if upstream.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    _ => {
                        stack_eof = true;
                        let _ = upstream.shutdown().await;
                    }
                }
            }
            read = upstream.read(&mut buf) => {
                match read {
                    Ok(0) | Err(_) => upstream_eof = true,
                    Ok(n) => {
                        if to_stack.send(FlowMsg::Data(handle, buf[..n].to_vec())).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    }
    let _ = to_stack.send(FlowMsg::Eof(handle)).await;
}

async fn run_stack(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: TunOptions,
    channel: PacketChannel,
    stats: Arc<StatsInner>,
    stop: Arc<AtomicBool>,
) {
    let PacketChannel {
        tx: host_tx,
        rx: mut host_rx,
        // Held for the stack task's lifetime: dropping it runs
        // platform teardown (Linux route/rule cleanup) when the
        // task ends or is aborted on shutdown.
        close_guard: _close_guard,
    } = channel;
    // protocol/tun/inbound.go MTU default (non-Android/non-NE): 65535.
    let mtu = if options.mtu == 0 {
        65535usize
    } else {
        (options.mtu as usize).min(65535)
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
    iface.set_any_ip(true);
    let mut cidrs: Vec<IpCidr> = Vec::new();
    for prefix in &options.address {
        if let Some((addr, bits)) = prefix.split_once('/') {
            if let (Ok(ip), Ok(bits)) = (addr.parse::<IpAddr>(), bits.parse::<u8>()) {
                cidrs.push(IpCidr::new(IpAddress::from(ip), bits));
            }
        }
    }
    iface.update_ip_addrs(|addrs| {
        for cidr in cidrs {
            let _ = addrs.push(cidr);
        }
    });
    // Default routes so replies to arbitrary client addresses leave
    // through this interface (any_ip acceptance + route lookup).
    for prefix in &options.address {
        if let Some((addr, _)) = prefix.split_once('/') {
            match addr.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => {
                    let _ = iface.routes_mut().add_default_ipv4_route(v4);
                }
                Ok(IpAddr::V6(v6)) => {
                    let _ = iface.routes_mut().add_default_ipv6_route(v6);
                }
                _ => {}
            }
        }
    }
    let hijack_addrs = dns_hijack_addresses(&options);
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
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows: HashMap<SocketHandle, Flow> = HashMap::new();
    let (flow_tx, mut flow_rx) = mpsc::channel::<FlowMsg>(1024);
    let started = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        let now = SmolInstant::from_millis(started.elapsed().as_millis() as i64);
        // Service sockets: stack -> bridge, bridge buffer -> stack.
        let handles: Vec<SocketHandle> = flows.keys().copied().collect();
        for handle in handles {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            let mut remove = false;
            if let Some(flow) = flows.get_mut(&handle) {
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
                // Client half-closed and everything received: tell the
                // bridge once (empty chunk = EOF sentinel).
                // Peer FIN received (CloseWait and beyond); SynReceived
                // also has may_recv()==false and must not count as EOF.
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
            if remove {
                if let Some(flow) = flows.remove(&handle) {
                    let _ = flow.to_bridge.try_send(Vec::new());
                }
                sockets.remove(handle);
            }
        }

        iface.poll(now, &mut device, &mut sockets);
        while let Some(packet) = device.tx.pop_front() {
            stats.packets_out.fetch_add(1, Ordering::Relaxed);
            if host_tx.try_send(packet).is_err() {
                // Host not draining; drop rather than stall the stack.
            }
        }

        let delay = iface
            .poll_delay(now, &sockets)
            .map(|d| std::time::Duration::from_millis(d.total_millis()))
            .unwrap_or(std::time::Duration::from_millis(100))
            .min(std::time::Duration::from_millis(100));
        tokio::select! {
            packet = host_rx.recv() => {
                let Some(packet) = packet else { break };
                stats.packets_in.fetch_add(1, Ordering::Relaxed); handle_packet(
                    &engine, &tag, packet, &hijack_addrs, &mut device,
                    &mut sockets, &mut flows, &flow_tx, &host_tx, &stats,
                    udp_timeout, udp_mapping, udp_filtering, udp_nat_max,
                ).await;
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
            _ = tokio::time::sleep(delay) => {}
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
    let mut pseudo = Vec::new();
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&[0, protocol]);
            pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
        }
        _ => return false,
    }
    pseudo.extend_from_slice(segment);
    packet_checksum(&pseudo) == 0
}

/// Validate one ingress packet before dispatch and trim it to
/// its IP total/payload length (and UDP length). `None` drops
/// the packet. Fragmented packets never reach here (counted
/// and dropped by the caller), so transport checksums are
/// always over a complete segment.
fn validate_ingress_packet(
    mut packet: Vec<u8>,
    parsed: &transport::stack::ParsedPacket,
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

#[allow(clippy::too_many_arguments)]
async fn handle_packet(
    engine: &Arc<dyn DialContext>,
    tag: &str,
    packet: Vec<u8>,
    hijack_addrs: &[IpAddr],
    device: &mut QueueDevice,
    sockets: &mut SocketSet<'_>,
    flows: &mut HashMap<SocketHandle, Flow>,
    flow_tx: &mpsc::Sender<FlowMsg>,
    host_tx: &mpsc::Sender<Vec<u8>>,
    stats: &Arc<StatsInner>,
    udp_timeout: std::time::Duration,
    udp_mapping: adapter::NatBehavior,
    udp_filtering: adapter::NatBehavior,
    udp_nat_max: u32,
) {
    let Some(parsed) = parse_ip(&packet) else {
        return;
    };
    if parsed.fragmented {
        stats.fragments_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let Some(packet) = validate_ingress_packet(packet, &parsed, stats) else {
        return;
    };
    let payload = &packet[parsed.payload_offset.min(packet.len())..];
    match parsed.protocol {
        PROTO_TCP if payload.len() >= 20 => {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            let flags = payload[13];
            let syn = flags & 0x02 != 0;
            let ack = flags & 0x10 != 0;
            let known = flows
                .values()
                .any(|f| f.src == (parsed.src, src_port) && f.dst == (parsed.dst, dst_port));
            if syn && !ack && !known {
                // JudgeFlow (protocol/tun/inbound.go): reject verdict
                // means no listening socket, stack answers RST;
                // method drop discards the SYN silently instead.
                let target = Target {
                    host: parsed.dst.to_string(),
                    port: dst_port,
                    network: "tcp".into(),
                    inbound: tag.to_string(),
                    meta: common::TargetMeta {
                        source_ip: Some(parsed.src),
                        source_port: Some(src_port),
                        ..Default::default()
                    },
                };
                if let Ok(RouteDecision::Reject { method, .. }) = engine.route(&target) {
                    stats.tcp_rejected.fetch_add(1, Ordering::Relaxed);
                    if method != option::RejectMethod::Drop {
                        device.rx.push_back(packet);
                    }
                    return;
                }
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                    tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                );
                let listen = IpListenEndpoint {
                    addr: Some(IpAddress::from(parsed.dst)),
                    port: dst_port,
                };
                if socket.listen(listen).is_err() {
                    device.rx.push_back(packet);
                    return;
                }
                let handle = sockets.add(socket);
                let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
                flows.insert(
                    handle,
                    Flow {
                        src: (parsed.src, src_port),
                        dst: (parsed.dst, dst_port),
                        to_bridge,
                        inbound: VecDeque::new(),
                        bridge_eof: false,
                        notified_eof: false,
                    },
                );
                stats.tcp_flows.fetch_add(1, Ordering::Relaxed);
                let hijack = hijack_addrs.contains(&parsed.dst);
                tokio::spawn(bridge_flow(
                    engine.clone(),
                    tag.to_string(),
                    handle,
                    (parsed.src, src_port),
                    (parsed.dst, dst_port),
                    from_stack,
                    flow_tx.clone(),
                    hijack,
                ));
            }
            device.rx.push_back(packet);
        }
        PROTO_UDP if payload.len() >= 8 => {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            let dns_payload = &payload[8..];
            let target = Target {
                host: parsed.dst.to_string(),
                port: dst_port,
                network: "udp".into(),
                inbound: tag.to_string(),
                meta: common::TargetMeta {
                    source_ip: Some(parsed.src),
                    source_port: Some(src_port),
                    // JudgeFlow ProtocolDNS marking: hijack
                    // address, port 53, or a sniffed DNS payload
                    // makes protocol:dns rules match on TUN UDP
                    // (no stream sniffing exists for packets).
                    protocol: (hijack_addrs.contains(&parsed.dst)
                        || dst_port == 53
                        || looks_like_dns_query(dns_payload))
                    .then(|| "dns".to_string()),
                    ..Default::default()
                },
            };
            let decision = engine.route(&target);
            let hijack = hijack_addrs.contains(&parsed.dst)
                || matches!(decision, Ok(RouteDecision::HijackDns));
            if !hijack {
                if let Ok(RouteDecision::Reject { method, .. }) = decision {
                    // JudgeFlow reject: default answers ICMP
                    // port-unreachable, drop discards silently.
                    stats.udp_rejected.fetch_add(1, Ordering::Relaxed);
                    if method != option::RejectMethod::Drop {
                        let reply = build_icmp_unreachable(&packet, true);
                        if !reply.is_empty() {
                            stats.packets_out.fetch_add(1, Ordering::Relaxed);
                            let _ = host_tx.try_send(reply);
                        }
                    }
                    return;
                }
            }
            if hijack {
                // NewDNSPacket -> router.HijackDNSPacket; reply is a
                // synthesized UDP packet (sing-tun flow_dns.go).
                // Spawned with a timeout: an inline await here
                // stalls the whole smoltcp stack loop while DNS
                // resolves; failure/timeout answers SERVFAIL.
                stats.udp_dns_hijacked.fetch_add(1, Ordering::Relaxed);
                let engine = engine.clone();
                let tag = tag.to_string();
                let host_tx = host_tx.clone();
                let stats = stats.clone();
                let query = dns_payload.to_vec();
                let (dst_ip, src_ip) = (parsed.dst, parsed.src);
                tokio::spawn(async move {
                    // Outer bound aligned with the DNS layer's own
                    // total deadline (configured dns/action
                    // timeouts), never below it: the old hardcoded
                    // 5s cut exchanges the DNS layer would have
                    // completed within its 10s default.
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
                            engine.log(
                                common::LogLevel::Warn,
                                format!(
                                    "tun[{tag}] dns hijack exchange {question} failed: {error}"
                                ),
                            );
                            dns_servfail(&query)
                        }
                        Err(_) => {
                            engine.log(
                                common::LogLevel::Warn,
                                format!(
                                    "tun[{tag}] dns hijack exchange {question} timeout after {bound:?}"
                                ),
                            );
                            dns_servfail(&query)
                        }
                    };
                    if !resp.is_empty() {
                        let reply = build_udp_packet(dst_ip, dst_port, src_ip, src_port, &resp);
                        if !reply.is_empty() {
                            stats.packets_out.fetch_add(1, Ordering::Relaxed);
                            let _ = host_tx.try_send(reply);
                        }
                    }
                });
            } else {
                // NAT through the engine UDP session table
                // (sing-tun udp_nat.go + routePacketConnection).
                // Spawned so session creation does not stall the
                // stack loop; the session table serializes
                // first-packet creation per session key.
                let engine = engine.clone();
                let tag = tag.to_string();
                let host_tx = host_tx.clone();
                let stats = stats.clone();
                let src = (parsed.src, src_port);
                let dst = common::UdpAddr::new(parsed.dst.to_string(), dst_port);
                let payload = dns_payload.to_vec();
                tokio::spawn(async move {
                    let reply_tx = host_tx.clone();
                    let result = engine
                        .udp_forward(
                            &tag,
                            src,
                            &dst,
                            &payload,
                            udp_timeout,
                            udp_mapping,
                            udp_filtering,
                            udp_nat_max,
                            adapter::ReplySink::Tun {
                                host_tx: reply_tx,
                                client: src,
                            },
                        )
                        .await;
                    match result {
                        Ok(()) => {
                            stats.udp_forwarded.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => {
                            engine.log(
                                common::LogLevel::Warn,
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
        }
        PROTO_ICMPV4 | PROTO_ICMPV6 => {
            let echo = match parsed.protocol {
                PROTO_ICMPV4 => payload.first() == Some(&8),
                _ => payload.first() == Some(&128),
            };
            if echo {
                stats.icmp_echo_requests.fetch_add(1, Ordering::Relaxed);
                // Route reject for ICMP echo (rule_action.go):
                // default = host-unreachable, drop = discard,
                // reply = echo reply.
                let target = Target {
                    host: parsed.dst.to_string(),
                    port: 0,
                    network: "icmp".into(),
                    inbound: tag.to_string(),
                    meta: common::TargetMeta {
                        source_ip: Some(parsed.src),
                        ..Default::default()
                    },
                };
                if let Ok(RouteDecision::Reject { method, .. }) = engine.route(&target) {
                    let reply = match method {
                        option::RejectMethod::Default => build_icmp_unreachable(&packet, false),
                        option::RejectMethod::Drop => Vec::new(),
                        option::RejectMethod::Reply => build_icmp_echo_reply(&packet),
                    };
                    if !reply.is_empty() {
                        stats.packets_out.fetch_add(1, Ordering::Relaxed);
                        let _ = host_tx.try_send(reply);
                    }
                    return;
                }
            }
            // Stack answers echo locally (deviation: official forwards
            // via ping socket, sing-tun ping/destination.go).
            device.rx.push_back(packet);
        }
        _ => {
            device.rx.push_back(packet);
        }
    }
}

/// Start one tun inbound on a host-provided packet channel
/// (official: `protocol/tun/inbound.go` Start with platform
/// interface already opened by the host).
pub async fn start_tun(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: TunOptions,
    channel: PacketChannel,
) -> Result<TunHandle, CoreError> {
    start_tun_inner(engine, tag, options, channel, false).await
}

/// Start one tun inbound whose host platform already applied the
/// host-owned fields (libbox `OpenTun` contract: the full
/// `TunOptions` were delivered to the host, which owns
/// auto_route/strict_route/package filters/http_proxy/native DNS).
/// Kernel-unimplemented fields still error explicitly.
pub async fn start_tun_host_applied(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: TunOptions,
    channel: PacketChannel,
) -> Result<TunHandle, CoreError> {
    start_tun_inner(engine, tag, options, channel, true).await
}

async fn start_tun_inner(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: TunOptions,
    channel: PacketChannel,
    host_applied: bool,
) -> Result<TunHandle, CoreError> {
    let mut unimplemented = unimplemented_platform_fields(&options);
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
    if options.address.is_empty() {
        return Err(msg(format!(
            "tun inbound {tag}: address is required for the userspace stack"
        )));
    }
    let stats = Arc::new(StatsInner::default());
    let stop = Arc::new(AtomicBool::new(false));
    let tag = tag.to_string();
    let task_stats = stats.clone();
    let task_stop = stop.clone();
    let task = tokio::spawn(async move {
        run_stack(engine, tag, options, channel, task_stats, task_stop).await;
    });
    Ok(TunHandle { stats, stop, task })
}

#[cfg(test)]
mod dns_hijack_tests {
    use super::{dns_servfail, looks_like_dns_query};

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

    #[test]
    fn fd_reader_exits_and_closes_fd_after_host_channel_drops() {
        use std::os::fd::IntoRawFd;
        // Idle socketpair end as a stand-in TUN fd: no packet
        // ever arrives, so a blocking-read reader would leak.
        let (peer, kernel_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let host = super::packet_channel_from_fd(kernel_end.into_raw_fd());
        drop(host);
        // Reader polls tx.is_closed() every 200ms, then drops
        // its fd; the peer then observes EOF on write side
        // shutdown check via a read timeout returning 0/error
        // once both kernel halves are gone. Writer thread exits
        // when host tx drops, reader when host rx drops.
        peer.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut peer = peer;
        let mut buf = [0u8; 1];
        use std::io::Read;
        match peer.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => panic!("unexpected {n} bytes from idle fd channel"),
            Err(error) => panic!("fd not closed after host drop: {error}"),
        }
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
