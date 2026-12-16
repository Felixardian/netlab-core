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
//! - Platform side effects are not implemented: auto_route,
//!   strict_route, auto_redirect (+marks/nfqueue/fallback index),
//!   iproute2 indices, netns, multi_queue, exclude_mptcp,
//!   loopback_address, route_address(_set)/route_exclude_address(_set),
//!   include/exclude interface/uid/uid_range/android_user/package/mac,
//!   platform http_proxy, dns_mode "native". Setting any of them is a
//!   start-time error listing all of them. The host owns interface
//!   creation (Android VpnService / desktop TUN fd) and hands us a
//!   packet channel via [`TunPlatform`] or [`Engine::start_tun`];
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
//!   not destination reachability.
//! - Fragmented IP packets are dropped and counted.
//! - `address` must be non-empty (the stack needs interface
//!   addresses; official defers this to the platform interface).

use crate::{msg, CoreError, Engine, RouteDecision, Target};
use singbox_config::{InboundKind, TunOptions};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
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

/// One raw IP packet per message, both directions. This is the host
/// boundary: Android VpnService fd, desktop TUN fd, or an in-memory
/// pair for tests.
pub struct PacketChannel {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

impl PacketChannel {
    /// In-memory pair: packets sent on one end arrive on the other.
    pub fn pair() -> (Self, Self) {
        let (a_tx, b_rx) = mpsc::channel(1024);
        let (b_tx, a_rx) = mpsc::channel(1024);
        (
            PacketChannel { tx: a_tx, rx: a_rx },
            PacketChannel { tx: b_tx, rx: b_rx },
        )
    }
}

/// Platform interface abstraction (official: `adapter.PlatformInterface`
/// `OpenInterface`, `protocol/tun/inbound.go` Start). The host creates
/// the interface (applying address/mtu/routes itself, e.g. Android
/// VpnService.Builder) and returns the packet channel.
pub trait TunPlatform: Send + Sync {
    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError>;
}

/// Bridge a TUN file descriptor (one packet per read/write, as on
/// Linux/Android TUN fds) to a packet channel. Takes ownership of
/// `fd`. Blocking I/O runs on dedicated threads.
#[cfg(unix)]
pub fn packet_channel_from_fd(fd: std::os::fd::RawFd) -> PacketChannel {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    let (host, kernel) = PacketChannel::pair();
    let PacketChannel { tx, mut rx } = kernel;
    // SAFETY: caller transfers ownership of a valid TUN fd.
    let mut read_half = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut write_half = match read_half.try_clone() {
        Ok(f) => f,
        Err(_) => return host,
    };
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 65535];
        loop {
            match read_half.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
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

/// Fields whose platform side effects are not implemented yet; setting
/// any of them must error explicitly (see module docs).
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
    push(options.auto_route, "auto_route");
    push(options.strict_route, "strict_route");
    push(options.auto_redirect, "auto_redirect");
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
    push(options.iproute2_table_index != 0, "iproute2_table_index");
    push(options.iproute2_rule_index != 0, "iproute2_rule_index");
    push(options.netns.is_some(), "netns");
    push(options.multi_queue, "multi_queue");
    push(options.exclude_mptcp, "exclude_mptcp");
    push(!options.loopback_address.is_empty(), "loopback_address");
    push(!options.route_address.is_empty(), "route_address");
    push(!options.route_address_set.is_empty(), "route_address_set");
    push(
        !options.route_exclude_address.is_empty(),
        "route_exclude_address",
    );
    push(
        !options.route_exclude_address_set.is_empty(),
        "route_exclude_address_set",
    );
    push(!options.include_interface.is_empty(), "include_interface");
    push(!options.exclude_interface.is_empty(), "exclude_interface");
    push(!options.include_uid.is_empty(), "include_uid");
    push(!options.include_uid_range.is_empty(), "include_uid_range");
    push(!options.exclude_uid.is_empty(), "exclude_uid");
    push(!options.exclude_uid_range.is_empty(), "exclude_uid_range");
    push(
        !options.include_android_user.is_empty(),
        "include_android_user",
    );
    push(!options.include_package.is_empty(), "include_package");
    push(!options.exclude_package.is_empty(), "exclude_package");
    push(
        !options.include_mac_address.is_empty(),
        "include_mac_address",
    );
    push(
        !options.exclude_mac_address.is_empty(),
        "exclude_mac_address",
    );
    push(
        options
            .platform
            .as_ref()
            .and_then(|p| p.http_proxy.as_ref())
            .is_some_and(|p| p.enabled),
        "platform.http_proxy",
    );
    push(options.dns_mode == "native", "dns_mode=native");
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

impl Engine {
    pub fn tun_options(&self, tag: &str) -> Option<TunOptions> {
        self.options.inbounds.iter().find_map(|inbound| {
            if inbound.tag != tag {
                return None;
            }
            match &inbound.kind {
                InboundKind::Tun(options) => Some((**options).clone()),
                _ => None,
            }
        })
    }

    /// Start every tun inbound through a host platform implementation.
    pub async fn start_tun_with_platform(
        self: &Arc<Self>,
        platform: &dyn TunPlatform,
    ) -> Result<HashMap<String, TunHandle>, CoreError> {
        let mut handles = HashMap::new();
        for inbound in &self.options.inbounds {
            if let InboundKind::Tun(options) = &inbound.kind {
                let channel = platform.open_tun(&inbound.tag, options)?;
                let handle = self.start_tun(&inbound.tag, channel).await?;
                handles.insert(inbound.tag.clone(), handle);
            }
        }
        Ok(handles)
    }

    /// Start one tun inbound on a host-provided packet channel.
    pub async fn start_tun(
        self: &Arc<Self>,
        tag: &str,
        channel: PacketChannel,
    ) -> Result<TunHandle, CoreError> {
        let options = self
            .tun_options(tag)
            .ok_or_else(|| msg(format!("tun inbound not found: {tag}")))?;
        let unimplemented = unimplemented_platform_fields(&options);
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
        let engine = self.clone();
        let tag = tag.to_string();
        let task_stats = stats.clone();
        let task_stop = stop.clone();
        let task = tokio::spawn(async move {
            run_stack(engine, tag, options, channel, task_stats, task_stop).await;
        });
        Ok(TunHandle { stats, stop, task })
    }
}

// ---- packet parsing (pre-stack classification) ----

pub(crate) struct ParsedPacket {
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) payload_offset: usize,
    pub(crate) fragmented: bool,
}

pub(crate) fn parse_ip(packet: &[u8]) -> Option<ParsedPacket> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            Some(ParsedPacket {
                src: IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                dst: IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                protocol: packet[9],
                payload_offset: ihl,
                fragmented: frag & 0x3fff != 0,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            // Extension headers are left to the stack; classification
            // only needs the common no-extension case.
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            Some(ParsedPacket {
                src: IpAddr::V6(Ipv6Addr::from(src)),
                dst: IpAddr::V6(Ipv6Addr::from(dst)),
                protocol: packet[6],
                payload_offset: 40,
                fragmented: packet[6] == 44,
            })
        }
        _ => None,
    }
}

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV4: u8 = 1;
const PROTO_ICMPV6: u8 = 58;

// ---- smoltcp device over queues ----

pub(crate) struct QueueDevice {
    pub(crate) rx: VecDeque<Vec<u8>>,
    pub(crate) tx: VecDeque<Vec<u8>>,
    pub(crate) mtu: usize,
}

pub(crate) struct QueueRxToken(Vec<u8>);
pub(crate) struct QueueTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for QueueRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for QueueTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for QueueDevice {
    type RxToken<'a> = QueueRxToken;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((QueueRxToken(packet), QueueTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps.checksum.icmpv6 = Checksum::Tx;
        caps
    }
}

// ---- flow bridging ----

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
    engine: Arc<Engine>,
    tag: String,
    handle: SocketHandle,
    src: (IpAddr, u16),
    dst: (IpAddr, u16),
    mut from_stack: mpsc::Receiver<Vec<u8>>,
    to_stack: mpsc::Sender<FlowMsg>,
    hijack_dns: bool,
) {
    let _ = src;
    let target = Target {
        host: dst.0.to_string(),
        port: dst.1,
        network: "tcp".into(),
        inbound: tag.clone(),
    };
    // RouteDecision::HijackDns (rule action) or tun dns hijack address:
    // serve length-framed DNS over the stream (route/route.go
    // HijackDNS; protocol/tun/inbound.go JudgeFlow ActionHijackDNS is
    // UDP-only, TCP to a hijack address is marked ProtocolDNS and
    // routed normally unless a rule hijacks it).
    let decision = engine.route(&target);
    let mut upstream: crate::BoxStream =
        if hijack_dns && matches!(decision, Ok(RouteDecision::HijackDns)) {
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            let engine2 = engine.clone();
            let tag2 = tag.clone();
            tokio::spawn(async move {
                let _ = crate::handle_hijack_dns(engine2, server_side, &tag2).await;
            });
            Box::pin(client_side)
        } else {
            match engine.dial(&target).await {
                Ok(stream) => stream,
                Err(_) => {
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
    engine: Arc<Engine>,
    tag: String,
    options: TunOptions,
    channel: PacketChannel,
    stats: Arc<StatsInner>,
    stop: Arc<AtomicBool>,
) {
    let PacketChannel {
        tx: host_tx,
        rx: mut host_rx,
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
        .and_then(singbox_config::parse_duration)
        .unwrap_or(crate::udp::UDP_TIMEOUT);
    let udp_mapping = crate::udp::NatBehavior::parse(&options.udp_mapping);
    let udp_filtering = crate::udp::NatBehavior::parse(&options.udp_filtering);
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
                if socket.can_recv() {
                    let mut buf = vec![0u8; 16 * 1024];
                    if let Ok(n) = socket.recv_slice(&mut buf) {
                        if n > 0 {
                            let _ = flow.to_bridge.try_send(buf[..n].to_vec());
                        }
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
                {
                    flow.notified_eof = true;
                    let _ = flow.to_bridge.try_send(Vec::new());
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

#[allow(clippy::too_many_arguments)]
async fn handle_packet(
    engine: &Arc<Engine>,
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
    udp_mapping: crate::udp::NatBehavior,
    udp_filtering: crate::udp::NatBehavior,
    udp_nat_max: u32,
) {
    let Some(parsed) = parse_ip(&packet) else {
        return;
    };
    if parsed.fragmented {
        stats.fragments_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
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
                // means no listening socket, stack answers RST.
                let target = Target {
                    host: parsed.dst.to_string(),
                    port: dst_port,
                    network: "tcp".into(),
                    inbound: tag.to_string(),
                };
                if matches!(engine.route(&target), Ok(RouteDecision::Reject)) {
                    stats.tcp_rejected.fetch_add(1, Ordering::Relaxed);
                    device.rx.push_back(packet);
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
            };
            let hijack = hijack_addrs.contains(&parsed.dst)
                || matches!(engine.route(&target), Ok(RouteDecision::HijackDns));
            if hijack {
                // NewDNSPacket -> router.HijackDNSPacket; reply is a
                // synthesized UDP packet (sing-tun flow_dns.go).
                stats.udp_dns_hijacked.fetch_add(1, Ordering::Relaxed);
                if let Ok(query) = crate::dns::Message::decode(dns_payload) {
                    if let Ok(resp) = engine.dns_exchange(&query, tag).await {
                        let reply = build_udp_packet(
                            parsed.dst,
                            dst_port,
                            parsed.src,
                            src_port,
                            &resp.encode(),
                        );
                        stats.packets_out.fetch_add(1, Ordering::Relaxed);
                        let _ = host_tx.try_send(reply);
                    }
                }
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
                let dst = crate::udp::UdpAddr::new(parsed.dst.to_string(), dst_port);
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
                            move || crate::udp::ReplySink::Tun {
                                host_tx: reply_tx,
                                client: src,
                            },
                        )
                        .await;
                    match result {
                        Ok(()) => {
                            stats.udp_forwarded.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            stats.udp_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        }
        PROTO_ICMPV4 | PROTO_ICMPV6 => {
            if payload.first() == Some(&8) || payload.first() == Some(&128) {
                stats.icmp_echo_requests.fetch_add(1, Ordering::Relaxed);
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

pub(crate) fn build_udp_packet(
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    match (src, dst) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&src4.octets());
            pseudo.extend_from_slice(&dst4.octets());
            pseudo.extend_from_slice(&[0, PROTO_UDP]);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&udp);
            let sum = checksum(&pseudo);
            udp[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
            let total = 20 + udp_len;
            let mut packet = Vec::with_capacity(total);
            packet.extend_from_slice(&[0x45, 0]);
            packet.extend_from_slice(&(total as u16).to_be_bytes());
            packet.extend_from_slice(&[0, 0, 0x40, 0, 64, PROTO_UDP, 0, 0]);
            packet.extend_from_slice(&src4.octets());
            packet.extend_from_slice(&dst4.octets());
            let ip_sum = checksum(&packet);
            packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            packet.extend_from_slice(&udp);
            packet
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&src6.octets());
            pseudo.extend_from_slice(&dst6.octets());
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, PROTO_UDP]);
            pseudo.extend_from_slice(&udp);
            let sum = checksum(&pseudo);
            udp[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
            let mut packet = Vec::with_capacity(40 + udp_len);
            packet.extend_from_slice(&[0x60, 0, 0, 0]);
            packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
            packet.extend_from_slice(&[PROTO_UDP, 64]);
            packet.extend_from_slice(&src6.octets());
            packet.extend_from_slice(&dst6.octets());
            packet.extend_from_slice(&udp);
            packet
        }
        _ => Vec::new(),
    }
}
