//! Generic userspace inner stack for VPN endpoints.
//!
//! Reference (official sing-box): endpoints build a device via
//! `transport/device` + sing-tun stack (`protocol/masque/endpoint.go`
//! `newDeviceOptions`, same pattern in openvpn/openconnect/ikev2
//! endpoint wrappers): the endpoint is an outbound for tcp/udp
//! (DialContext/ListenPacket) and, for server endpoints, accepted
//! flows are handed to the router handler. Here the same shape is
//! reproduced with the own TCP engine
//! (`netstack::tcp_engine`, sing-tun 1:1 batch 3; previously
//! smoltcp): client-side dial via `TcpEngine::connect` + UDP
//! NAT registrations, server-side any-IP TCP accept via
//! `accept_syn` bridged to `DialContext::dial` (route rules
//! apply with the endpoint tag as inbound, own tunnel address
//! rewritten to loopback as JudgeHostFlow) and UDP forwarded
//! through `DialContext::udp_forward`.
//!
//! Deviations: unsolicited inbound TCP is only accepted when a
//! forwarder is configured (server endpoints); ICMP echo to a
//! stack address is answered locally, echo to other
//! destinations is forwarded through the router when a
//! forwarder is configured (`DialContext::icmp_echo`).
//! Non-echo ICMP generation mirrors a host stack: timestamp
//! /information requests to a stack address are answered
//! locally, UDP to a stack address with no registration (and
//! no forwarder) answers port-unreachable, and upper
//! protocols the stack does not implement answer
//! protocol-unreachable/parameter-problem; other non-echo
//! ICMP is dropped.
//!
//! Device options (option/{wireguard,masque,openvpn,
//! openconnect,ikev2}.go): `tcp_congestion_control`
//! reno/cubic/bbr select the engine congestion control
//! ("" = cubic),
//! `udp_mapping`/`udp_filtering` implement the sing-tun NAT
//! behaviors (endpoint-independent / address-dependent /
//! address-and-port-dependent) for client packet connections
//! and are forwarded to the engine NAT for server flows.
//! `system: true` additionally bridges a real Linux TUN
//! interface (`crate::system_device`, EP2): kernel-routed
//! packets encapsulate directly and host-addressed
//! decapsulated packets are delivered to the kernel, while
//! stack-dialed flows and non-local (forwarded) traffic keep
//! using the inner stack; `gso` reaches that TUN device
//! (default on with `system`, no-op userspace, EP1).

use crate::on_demand::{LeasePacketConn, LeaseStream, OnDemandController};
use crate::system_device::{start_system_device, SystemDevice, SystemDeviceOptions};
use adapter::{
    channel_pair, DialContext, EndpointDnsConfig, FlowPort, FlowReturn, NatBehavior, PacketConn,
    ReplySink,
};
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use netstack::stack::{parse_ip, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use netstack::tcp_engine::{CongestionControl, ConnId, TcpEngine, TcpEngineConfig, TcpState};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-flow bridge->engine byte cap. The bridge writer is
/// ack-gated (see `FlowMsg::Data`), so a full buffer
/// backpressures the writer instead of silently dropping
/// stream bytes (the previous behaviour corrupted any
/// flow whose writer outran the engine by 256 KiB).
const FLOW_INBOUND_CAP: usize = 256 * 1024;

/// Send one packet on a bounded packet channel, counting
/// drops (full/closed) instead of discarding silently.
/// UDP/ICMP replies legitimately drop under pressure;
/// TCP engine output is drained by capacity instead and
/// only reaches here when the channel can take it.
fn send_packet_out(packet_out: &mpsc::Sender<Vec<u8>>, packet: Vec<u8>, drops: &AtomicU64) {
    if packet_out.try_send(packet).is_err() {
        drops.fetch_add(1, Ordering::Relaxed);
    }
}

/// Inner-stack device options shared by all endpoints.
#[derive(Debug, Clone, Default)]
pub struct StackOptions {
    pub tcp_congestion_control: String,
    pub udp_mapping: String,
    pub udp_filtering: String,
    /// Client `on_demand` (adapter/endpoint/on_demand.go):
    /// controller with keep-idle default true; dial/listen
    /// hold activity leases, suspension drops stack packets
    /// (device Down) until a lease or keep-idle resumes it.
    pub on_demand: bool,
    /// `system: true` Linux TUN bridge (EP2); `None` is the
    /// userspace-only device.
    pub system: Option<SystemDeviceOptions>,
}

impl StackOptions {
    pub fn from_common(common: &common::VpnCommon) -> Self {
        Self {
            tcp_congestion_control: common.tcp_congestion_control.clone(),
            udp_mapping: common.udp_mapping.clone(),
            udp_filtering: common.udp_filtering.clone(),
            on_demand: common.on_demand,
            system: common
                .system
                .then(|| SystemDeviceOptions::resolve(&common.name, common.gso)),
        }
    }
    pub fn mapping(&self) -> NatBehavior {
        nat_behavior(&self.udp_mapping)
    }
    pub fn filtering(&self) -> NatBehavior {
        nat_behavior(&self.udp_filtering)
    }
}

/// ListenOptions fields endpoint servers do not honor:
/// inbound detour injection and PROXY protocol parsing are not
/// implemented for endpoint listeners, so setting them errors
/// explicitly instead of being silently ignored.
pub fn listen_problems(listen: &common::ListenOptions) -> Vec<String> {
    let mut problems = Vec::new();
    if listen.detour.is_some() {
        problems.push("detour (inbound detour unimplemented for endpoints)".into());
    }
    if listen.proxy_protocol {
        problems.push("proxy_protocol".into());
    }
    if listen.proxy_protocol_accept_no_header {
        problems.push("proxy_protocol_accept_no_header".into());
    }
    problems
}

pub fn nat_behavior(value: &str) -> NatBehavior {
    match value {
        "address_dependent" => NatBehavior::AddressDependent,
        "address_and_port_dependent" => NatBehavior::AddressAndPortDependent,
        _ => NatBehavior::EndpointIndependent,
    }
}

/// tcp_congestion_control for the inner TCP engine
/// (option/tcp_congestion.go; "" = cubic, bbr included).
pub fn congestion_control(algorithm: &str) -> CongestionControl {
    CongestionControl::parse(algorithm).unwrap_or_default()
}

type UdpNatMap = HashMap<(IpAddr, u16), mpsc::Sender<(UdpAddr, Vec<u8>)>>;
/// (client, original destination, reply source, payload)
type UdpReply = ((IpAddr, u16), IpAddr, UdpAddr, Vec<u8>);

enum Cmd {
    DialTcp {
        dst: SocketAddr,
        // A host may reserve a source and its routing policy for the full
        // wire lifetime, including queued FINs after the caller drops.
        binding: Option<(u16, Box<dyn Send>)>,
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
}

pub struct UdpRegistration {
    pub local_port: u16,
    pub rx: mpsc::Receiver<(UdpAddr, Vec<u8>)>,
}

/// L3 packet port for an endpoint device (official:
/// endpoint device implements sing-tun Port; pre-match flow
/// traffic is injected as inner packets and decapsulated
/// packets are offered to the dispatcher return path before
/// the inner stack/forwarder).
pub struct EndpointFlowPort {
    addresses: Vec<IpAddr>,
    mtu: usize,
    packet_out: mpsc::Sender<Vec<u8>>,
    returns: Mutex<Vec<Arc<dyn FlowReturn>>>,
    suspended: Arc<AtomicBool>,
    on_demand: Option<Arc<OnDemandController>>,
}

impl EndpointFlowPort {
    pub fn new(addresses: Vec<IpAddr>, mtu: usize, packet_out: mpsc::Sender<Vec<u8>>) -> Arc<Self> {
        Self::with_suspended(
            addresses,
            mtu,
            packet_out,
            Arc::new(AtomicBool::new(false)),
            None,
        )
    }

    pub fn with_suspended(
        addresses: Vec<IpAddr>,
        mtu: usize,
        packet_out: mpsc::Sender<Vec<u8>>,
        suspended: Arc<AtomicBool>,
        on_demand: Option<Arc<OnDemandController>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            addresses,
            mtu,
            packet_out,
            returns: Mutex::new(Vec::new()),
            suspended,
            on_demand,
        })
    }

    /// Offer a decapsulated packet to dispatcher return
    /// paths; true when consumed.
    pub fn offer_return(&self, packet: &[u8]) -> bool {
        let returns = self.returns.lock().unwrap().clone();
        returns
            .iter()
            .any(|return_path| return_path.return_packet(packet))
    }
}

impl FlowPort for EndpointFlowPort {
    fn port_addresses(&self) -> (Option<IpAddr>, Option<IpAddr>) {
        (
            self.addresses.iter().copied().find(|ip| ip.is_ipv4()),
            self.addresses.iter().copied().find(|ip| ip.is_ipv6()),
        )
    }
    fn port_mtu(&self) -> u32 {
        self.mtu.min(u32::MAX as usize) as u32
    }
    fn attach_return(&self, return_path: Arc<dyn FlowReturn>) -> Result<(), CoreError> {
        let mut returns = self.returns.lock().unwrap();
        if !returns.iter().any(|path| Arc::ptr_eq(path, &return_path)) {
            returns.push(return_path);
        }
        Ok(())
    }
    fn detach_return(&self, return_path: &Arc<dyn FlowReturn>) {
        self.returns
            .lock()
            .unwrap()
            .retain(|path| !Arc::ptr_eq(path, return_path));
    }
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<(), CoreError> {
        if self.suspended.load(Ordering::SeqCst) {
            // Packet wake (official TouchPacket resume):
            // pre-match flow traffic resumes the endpoint
            // and arms the grace window.
            match &self.on_demand {
                Some(controller) => controller.touch_packet(true),
                None => return Err(msg("endpoint suspended (on_demand)")),
            }
        }
        for packet in packets {
            self.packet_out
                .try_send(packet.clone())
                .map_err(|_| msg("endpoint packet queue full/closed"))?;
        }
        Ok(())
    }
}

/// Graceful protocol teardown hook (adapter::Endpoint::close).
pub type CloseHook = Arc<dyn Fn() -> adapter::BoxFuture<'static, ()> + Send + Sync>;

/// `preferred_by` checker: (network, domain, address) ->
/// preferred. Exactly one of domain/address is set.
pub type PreferredChecker =
    std::sync::Arc<dyn Fn(&str, Option<&str>, Option<IpAddr>) -> bool + Send + Sync>;

/// Endpoint node handle: dial/listen_packet over the inner stack.
pub struct StackHandle {
    pub(crate) system_name: Option<String>,
    tag: String,
    cmd_tx: mpsc::Sender<Cmd>,
    addresses: Vec<IpAddr>,
    prefixes: Vec<(IpAddr, u8)>,
    mtu: usize,
    flow_port: Arc<EndpointFlowPort>,
    on_demand: Arc<OnDemandController>,
    dns_config: Mutex<Option<EndpointDnsConfig>>,
    /// `preferred_by` checker registered by the endpoint
    /// implementation (MASQUE client/server route ranges);
    /// `None` = no preferred routes.
    preferred: Mutex<Option<PreferredChecker>>,
    /// Graceful protocol teardown registered by the endpoint
    /// implementation (adapter::Endpoint::close), e.g. the
    /// IKEv2 client Delete exchange. Taken on first close so
    /// a repeated close is a no-op.
    close_hook: Mutex<Option<CloseHook>>,
    pub(crate) peer_terminated: Arc<AtomicBool>,
    /// Packets dropped at bounded packet channels
    /// (packet_out full/closed, system-device writer,
    /// UDP registration delivery) and NAT/registration
    /// entries refused or evicted at their caps, in the
    /// stack loop.
    packet_drops: Arc<AtomicU64>,
}

impl StackHandle {
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// Negotiated/configured address prefixes + MTU for the
    /// api endpoint-status tunnelInfo.
    pub fn prefixes(&self) -> &[(IpAddr, u8)] {
        &self.prefixes
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Counted packet drops at the stack's bounded
    /// channels (see `send_packet_out`).
    pub fn packet_dropped(&self) -> u64 {
        self.packet_drops.load(Ordering::Relaxed)
    }

    /// Record the DNS configuration pushed by the VPN
    /// server (endpoint-bound DNS servers read it through
    /// `adapter::Endpoint::dns_config`).
    pub fn set_dns_config(&self, config: EndpointDnsConfig) {
        *self.dns_config.lock().unwrap() = Some(config);
    }

    /// Register the graceful teardown run by
    /// `adapter::Endpoint::close` on engine shutdown.
    pub fn set_close_hook(&self, hook: CloseHook) {
        *self.close_hook.lock().unwrap() = Some(hook);
    }

    /// Register the `preferred_by` route checker
    /// (adapter.OutboundWithPreferredRoutes).
    pub fn set_preferred_checker(&self, checker: PreferredChecker) {
        *self.preferred.lock().unwrap() = Some(checker);
    }

    pub fn on_demand_suspended(&self) -> bool {
        self.on_demand.suspended()
    }

    pub async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        let lease = self
            .on_demand
            .acquire()
            .ok_or_else(|| msg(format!("endpoint {}: closed", self.tag)))?;
        let stream = self.dial_tcp_inner(dst).await?;
        if self.on_demand.enabled() {
            Ok(Box::pin(LeaseStream {
                inner: stream,
                _lease: lease,
            }))
        } else {
            Ok(stream)
        }
    }

    async fn dial_tcp_inner(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        self.dial_bound(dst, None).await
    }

    pub(crate) async fn dial_bound(
        &self,
        dst: SocketAddr,
        binding: Option<(u16, Box<dyn Send>)>,
    ) -> Result<BoxStream, CoreError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::DialTcp {
                dst,
                binding,
                reply,
            })
            .await
            .map_err(|_| msg(format!("endpoint {} is not ready yet", self.tag)))?;
        rx.await
            .map_err(|_| msg(format!("endpoint {} is not ready yet", self.tag)))?
    }

    pub async fn listen_packet(&self) -> Result<PacketConn, CoreError> {
        let lease = self
            .on_demand
            .acquire()
            .ok_or_else(|| msg(format!("endpoint {}: closed", self.tag)))?;
        let conn = self.listen_packet_inner().await?;
        if self.on_demand.enabled() {
            Ok(Arc::new(LeasePacketConn {
                inner: conn,
                _lease: lease,
            }))
        } else {
            Ok(conn)
        }
    }

    async fn listen_packet_inner(&self) -> Result<PacketConn, CoreError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::RegisterUdp { reply })
            .await
            .map_err(|_| msg(format!("endpoint {} is not ready yet", self.tag)))?;
        let registration = rx
            .await
            .map_err(|_| msg(format!("endpoint {} is not ready yet", self.tag)))?;
        let (conn, inject_tx, mut out_rx) = channel_pair();
        let cmd_tx = self.cmd_tx.clone();
        let local_port = registration.local_port;
        runtime::spawn_scoped(async move {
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
        runtime::spawn_scoped(async move {
            while let Some((src, payload)) = reg_rx.recv().await {
                if inject_tx.send((src, payload)).await.is_err() {
                    break;
                }
            }
        });
        Ok(conn)
    }
}

impl adapter::Endpoint for StackHandle {
    fn wait_disconnected(&self) -> adapter::BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            // run_stack drops the command receiver on pump EOF.
            self.cmd_tx.closed().await;
            if self.peer_terminated.load(Ordering::Acquire) {
                return Err(msg("VPN session terminated by peer"));
            }
            Ok(())
        })
    }

    fn dial_tcp<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move { StackHandle::dial_tcp(self, dst).await })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { StackHandle::listen_packet(self).await })
    }
    fn flow_port(&self) -> Option<Arc<dyn FlowPort>> {
        Some(self.flow_port.clone() as Arc<dyn FlowPort>)
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        self.addresses.clone()
    }
    fn dns_config(&self) -> Option<EndpointDnsConfig> {
        self.dns_config.lock().unwrap().clone()
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.on_demand.set_keep_idle_connections(keep);
    }
    fn preferred_domain(&self, domain: &str) -> bool {
        self.preferred
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|check| check("", Some(domain), None))
    }
    fn preferred_address(&self, network: &str, address: IpAddr) -> bool {
        self.preferred
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|check| check(network, None, Some(address)))
    }
    fn close<'a>(&'a self) -> adapter::BoxFuture<'a, ()> {
        Box::pin(async move {
            let hook = self.close_hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook().await;
            }
        })
    }
}

/// Forwarder for server endpoints: accepted inner flows go to the
/// engine router with the endpoint tag as inbound (official:
/// device handler -> router.NewConnectionEx).
pub struct Forwarder<E = Arc<dyn DialContext>> {
    pub engine: E,
    pub inbound: String,
    pub udp_timeout: Duration,
    pub udp_nat_max: u32,
    pub udp_mapping: NatBehavior,
    pub udp_filtering: NatBehavior,
    /// Authenticated user name for a flow source address
    /// (tailcat users allowlist; official metadata.User).
    pub user_lookup: Option<Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>>,
    /// Destination rewrite before routing (tailcat NAT64
    /// unmap / own-address loopback); replaces the default
    /// host-flow loopback rewrite when set.
    pub dst_rewrite: Option<Arc<dyn Fn(IpAddr) -> IpAddr + Send + Sync>>,
    /// UDP reply source presentation: (reply source,
    /// original destination) -> source shown to the client
    /// (tailcat NAT64 map back / own address).
    pub reply_source: Option<Arc<dyn Fn(IpAddr, IpAddr) -> IpAddr + Send + Sync>>,
}

/// Start the inner stack. `packet_out` receives inner IP packets to
/// encapsulate; the returned sender accepts decapsulated inner
/// packets. Runs on a dedicated thread (engine poll loop), same
/// structure as the tun inbound stack.
pub fn start_stack(
    tag: String,
    addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    udp_timeout: Duration,
    forwarder: Option<Forwarder>,
    packet_out: mpsc::Sender<Vec<u8>>,
    stack_options: StackOptions,
) -> Result<(Arc<StackHandle>, mpsc::Sender<Vec<u8>>), CoreError> {
    start_stack_inner(
        tag,
        addresses,
        mtu,
        udp_timeout,
        forwarder,
        packet_out,
        stack_options,
    )
}

// A registered endpoint can be owned by its router. Let those callers
// hold only a weak link between flows, without changing standalone servers.
pub(crate) trait ForwardContext: Send + Sync + 'static {
    fn router(&self) -> Option<Arc<dyn DialContext>>;
    /// Optional notification for a packet demultiplexer sharing the device.
    fn on_close(&self, _src: SocketAddr, _dst: SocketAddr) -> Option<Box<dyn FnOnce() + Send>> {
        None
    }
}
impl ForwardContext for Arc<dyn DialContext> {
    fn router(&self) -> Option<Arc<dyn DialContext>> {
        Some(self.clone())
    }
}
impl ForwardContext for std::sync::Weak<dyn DialContext> {
    fn router(&self) -> Option<Arc<dyn DialContext>> {
        self.upgrade()
    }
}

pub(crate) fn start_stack_inner(
    tag: String,
    addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    udp_timeout: Duration,
    forwarder: Option<Forwarder<impl ForwardContext>>,
    packet_out: mpsc::Sender<Vec<u8>>,
    stack_options: StackOptions,
) -> Result<(Arc<StackHandle>, mpsc::Sender<Vec<u8>>), CoreError> {
    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(1024);
    let (inner_tx, inner_rx) = mpsc::channel::<Vec<u8>>(1024);
    // on_demand controller (EP2): keep-idle defaults true,
    // so the endpoint starts and stays up; suspension only
    // follows a reference manager clearing keep-idle with no
    // activity lease held. Suspend = device Down: the stack
    // loop and flow port drop packets until resume.
    let suspended = Arc::new(AtomicBool::new(false));
    let on_demand = {
        let suspend_flag = suspended.clone();
        let resume_flag = suspended.clone();
        OnDemandController::new(
            stack_options.on_demand,
            move || {
                suspend_flag.store(true, Ordering::SeqCst);
                true
            },
            move || {
                resume_flag.store(false, Ordering::SeqCst);
            },
        )
    };
    // EP2: open the system TUN before spawning the stack so
    // a privilege/name failure is a start error, not a
    // half-started endpoint. Kernel packets encapsulate via
    // packet_out; host-bound decapsulated packets return
    // through the device writer (run_stack classify_inner).
    let system_device: Option<SystemDevice> = match &stack_options.system {
        Some(system) => {
            let on_demand_wake = on_demand.clone();
            let suspended_wake = suspended.clone();
            Some(
                start_system_device(
                    system,
                    &addresses,
                    mtu,
                    packet_out.clone(),
                    suspended.clone(),
                    Arc::new(move || {
                        on_demand_wake.touch_packet(suspended_wake.load(Ordering::SeqCst));
                    }),
                )
                .map_err(|e| msg(format!("endpoint {tag}: {e}")))?,
            )
        }
        None => None,
    };
    let packet_drops = Arc::new(AtomicU64::new(0));
    let flow_port = EndpointFlowPort::with_suspended(
        addresses.iter().map(|(ip, _)| *ip).collect(),
        mtu,
        packet_out.clone(),
        suspended.clone(),
        Some(on_demand.clone()),
    );
    let handle = Arc::new(StackHandle {
        system_name: system_device.as_ref().map(|device| device.name.clone()),
        tag: tag.clone(),
        cmd_tx,
        addresses: addresses.iter().map(|(ip, _)| *ip).collect(),
        prefixes: addresses.clone(),
        mtu,
        flow_port: flow_port.clone(),
        on_demand,
        dns_config: Mutex::new(None),
        preferred: Mutex::new(None),
        close_hook: Mutex::new(None),
        peer_terminated: Arc::new(AtomicBool::new(false)),
        packet_drops: packet_drops.clone(),
    });
    // Dedicated stack thread: carry the starting engine's
    // scope across so forwarder dials and inner-stack work
    // resolve that engine's store/clock.
    let scope = runtime::current_engine_scope();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("endpoint stack runtime");
        runtime.block_on(runtime::with_engine_scope_opt(
            scope,
            Box::pin(run_stack(
                tag,
                addresses,
                mtu,
                udp_timeout,
                forwarder,
                packet_out,
                cmd_rx,
                inner_rx,
                stack_options,
                flow_port,
                suspended,
                system_device,
                packet_drops,
            )),
        ));
    });
    Ok((handle, inner_tx))
}

enum FlowMsg {
    /// Bridge bytes plus the ack fired once they are
    /// admitted under `FLOW_INBOUND_CAP`; the bridge reads
    /// no more until acked, which is the backpressure
    /// that replaces the old silent drop at the cap.
    Data(ConnId, Vec<u8>, oneshot::Sender<()>),
    Eof(ConnId),
    Abort(ConnId),
}

/// Stack-dialed TCP (local, remote) endpoint tuple.
pub type TcpTuple = ((IpAddr, u16), (IpAddr, u16));

/// Where a decapsulated packet goes when a system interface
/// is present (EP2 system+stack split).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerRoute {
    /// Userspace inner stack: stack-dialed flow replies,
    /// registered UDP NAT ports, and non-local destinations
    /// (server forwarder / router).
    Stack,
    /// System TUN: host-addressed traffic the kernel owns
    /// (its own sockets, ICMP, listeners).
    System,
}

/// Classify a decapsulated packet for the system bridge.
/// Without a system device everything is `Stack` (callers
/// only consult this when one exists). A packet to a tunnel
/// address belonging to a stack-dialed TCP tuple or a
/// registered/mapped UDP port stays in the stack; other
/// host-addressed packets (including TCP SYNs to kernel
/// listeners and ICMP) go to the TUN. Non-local destinations
/// stay in the stack so server forwarding/routing applies.
pub fn classify_inner(
    packet: &[u8],
    local_ips: &[IpAddr],
    udp_ports: &HashSet<u16>,
    tcp_tuples: &HashSet<TcpTuple>,
) -> InnerRoute {
    let Some(parsed) = parse_ip(packet) else {
        return InnerRoute::Stack;
    };
    if !local_ips.contains(&parsed.dst) {
        return InnerRoute::Stack;
    }
    let payload = &packet[parsed.payload_offset.min(packet.len())..];
    match parsed.protocol {
        PROTO_UDP if payload.len() >= 4 => {
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            if udp_ports.contains(&dst_port) {
                InnerRoute::Stack
            } else {
                InnerRoute::System
            }
        }
        PROTO_TCP if payload.len() >= 4 => {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            if tcp_tuples.contains(&((parsed.dst, dst_port), (parsed.src, src_port))) {
                InnerRoute::Stack
            } else {
                InnerRoute::System
            }
        }
        _ => InnerRoute::System,
    }
}

struct TcpFlow {
    /// Stack-dialed (local, remote) tuple, for the system
    /// bridge split; `None` for accepted server flows.
    tuple: Option<TcpTuple>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
    to_bridge: mpsc::Sender<Vec<u8>>,
    inbound: VecDeque<u8>,
    /// Bridge chunks waiting for inbound space, with
    /// their acks. The ack-gated bridge keeps at most one
    /// outstanding; the queue only absorbs ordering races.
    held: VecDeque<(Vec<u8>, oneshot::Sender<()>)>,
    bridge_eof: bool,
    notified_eof: bool,
    close_write_sent: bool,
    pending_read: VecDeque<Vec<u8>>,
    pending: Option<oneshot::Sender<Result<BoxStream, CoreError>>>,
    deadline: Instant,
}

/// Per-registration sent-peer / mapping caps and the
/// registration-table cap: one endpoint client spraying
/// destinations must not grow NAT state without bound.
/// Oldest entries evict first; evictions are counted on
/// the stack packet-drop counter.
pub(crate) const UDP_REG_SENT_MAX: usize = 1024;
pub(crate) const UDP_REG_MAPPINGS_MAX: usize = 1024;
pub(crate) const UDP_REGS_MAX: usize = 4096;

struct UdpReg {
    tx: mpsc::Sender<(UdpAddr, Vec<u8>)>,
    last_seen: Instant,
    /// Destinations sent to, for address(-and-port)-dependent
    /// filtering (sing-tun udp_nat.go allowPeer).
    sent: HashSet<(IpAddr, u16)>,
    sent_order: VecDeque<(IpAddr, u16)>,
    /// Mapping ports by destination key for address(-and-port)-
    /// dependent mapping; endpoint-independent uses the base port.
    mappings: HashMap<(IpAddr, u16), u16>,
    mapping_order: VecDeque<(IpAddr, u16)>,
    evicted: u64,
}

impl UdpReg {
    fn record_sent(&mut self, dst: (IpAddr, u16)) {
        if self.sent.insert(dst) {
            self.sent_order.push_back(dst);
            while self.sent.len() > UDP_REG_SENT_MAX {
                let Some(oldest) = self.sent_order.pop_front() else {
                    break;
                };
                if self.sent.remove(&oldest) {
                    self.evicted += 1;
                }
            }
        }
    }

    /// Insert a mapping; returns the evicted mapping port
    /// (caller removes its port-owner entry), if any.
    fn record_mapping(&mut self, key: (IpAddr, u16), port: u16) -> Option<u16> {
        if self.mappings.insert(key, port).is_none() {
            self.mapping_order.push_back(key);
        }
        let mut evicted_port = None;
        while self.mappings.len() > UDP_REG_MAPPINGS_MAX {
            let Some(oldest) = self.mapping_order.pop_front() else {
                break;
            };
            if let Some(old_port) = self.mappings.remove(&oldest) {
                self.evicted += 1;
                evicted_port = Some(old_port);
            }
        }
        evicted_port
    }

    fn allows(&self, filtering: NatBehavior, src: IpAddr, src_port: u16) -> bool {
        match filtering {
            NatBehavior::EndpointIndependent => true,
            NatBehavior::AddressDependent => self.sent.iter().any(|(ip, _)| *ip == src),
            NatBehavior::AddressAndPortDependent => self.sent.contains(&(src, src_port)),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stack(
    tag: String,
    addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    udp_timeout: Duration,
    forwarder: Option<Forwarder<impl ForwardContext>>,
    packet_out: mpsc::Sender<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    mut inner_rx: mpsc::Receiver<Vec<u8>>,
    stack_options: StackOptions,
    flow_port: Arc<EndpointFlowPort>,
    suspended: Arc<AtomicBool>,
    system_device: Option<SystemDevice>,
    packet_drops: Arc<AtomicU64>,
) {
    let local_ips: Vec<IpAddr> = addresses.iter().map(|(ip, _)| *ip).collect();
    let mut engine = TcpEngine::new(TcpEngineConfig {
        mtu,
        congestion: congestion_control(&stack_options.tcp_congestion_control),
        ..Default::default()
    });
    let mut flows: HashMap<ConnId, TcpFlow> = HashMap::new();
    let mut udp_regs: HashMap<u16, UdpReg> = HashMap::new();
    // Actual mapping port -> base registration port.
    let mut udp_port_owner: HashMap<u16, u16> = HashMap::new();
    // Server UDP NAT reply channels keyed by client (ip, port):
    // replies are re-encapsulated as inner packets.
    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<UdpReply>(1024);
    let mut udp_nat: UdpNatMap = HashMap::new();
    let (flow_tx, mut flow_rx) = mpsc::channel::<FlowMsg>(1024);
    // Per-endpoint UDP dispatch gate (256 in flight +
    // engine-global 1024): bounds per-packet forwarder
    // spawns; excess packets drop counted.
    let udp_gate = Arc::new(runtime::UdpGate::new(runtime::UDP_PER_INBOUND_LIMIT));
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
    let src_for = |dst: IpAddr| -> Option<IpAddr> {
        local_ips
            .iter()
            .copied()
            .find(|a| a.is_ipv6() == dst.is_ipv6())
    };

    loop {
        let now_ms = started.elapsed().as_millis() as u64;
        // Service TCP flows (own engine; mirrors the tun
        // inbound own-engine service pass).
        let ids: Vec<ConnId> = flows.keys().copied().collect();
        for id in ids {
            let Some(flow) = flows.get_mut(&id) else {
                continue;
            };
            if flow.pending.is_some() {
                if engine.is_established(id) {
                    let reply = flow.pending.take().unwrap();
                    let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
                    flow.to_bridge = to_bridge;
                    let stream = bridge_stream(id, from_stack, flow_tx.clone());
                    let _ = reply.send(Ok(stream));
                } else if flow.pending.as_ref().is_some_and(|tx| tx.is_closed())
                    || engine.state(id).is_none()
                    || engine.is_reset(id)
                    || Instant::now() > flow.deadline
                {
                    let reply = flow.pending.take().unwrap();
                    let _ = reply.send(Err(msg(format!(
                        "endpoint {tag}: connect failed or timed out"
                    ))));
                    engine.abort(id, now_ms);
                    if let Some(flow) = flows.remove(&id) {
                        let _ = flow.to_bridge.try_send(Vec::new());
                    }
                    continue;
                }
            }
            // Bridge -> engine (bounded by transmit
            // profile): admit ack-gated held chunks as
            // inbound space frees, drain, admit again.
            admit_held(flow);
            drain_inbound(&mut engine, id, flow, now_ms);
            if admit_held(flow) {
                drain_inbound(&mut engine, id, flow, now_ms);
            }
            if flow.bridge_eof
                && flow.inbound.is_empty()
                && flow.held.is_empty()
                && !flow.close_write_sent
            {
                engine.close_write(id, now_ms);
                flow.close_write_sent = true;
            }
            // Engine -> bridge (chunk move, no copy; only read
            // while the bridge channel can take it, so a slow
            // reader backpressures the receive window instead
            // of dropping payload).
            if flow.pending_read.is_empty() && engine.read_ready_len(id) > 0 {
                flow.pending_read = engine.read_chunks(id, 256 * 1024, now_ms).into();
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
                && engine.peer_eof(id)
                && flow.pending_read.is_empty()
                && flow.to_bridge.try_send(Vec::new()).is_ok()
            {
                flow.notified_eof = true;
            }
            let dead = engine.state(id).is_none()
                || engine.is_reset(id)
                || (engine.state(id) == Some(TcpState::Closed) && flow.notified_eof);
            if dead {
                engine.forget(id);
                if let Some(flow) = flows.remove(&id) {
                    if let Some(done) = flow.on_close {
                        done();
                    }
                    let to_bridge = flow.to_bridge;
                    runtime::spawn_scoped(async move {
                        let _ = to_bridge.send(Vec::new()).await;
                    });
                }
            }
        }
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

        engine.poll(now_ms);
        let _ = engine.take_events();
        if !suspended.load(Ordering::SeqCst) {
            // Drain only what the packet channel can take;
            // the rest stays in the engine's bounded output
            // queue (counted there on overflow) instead of
            // being silently dropped into a full channel
            // while counted in flight. While suspended the
            // queue likewise holds for resume.
            for packet in engine.take_output_up_to(packet_out.capacity()) {
                if packet.len() <= mtu {
                    send_packet_out(&packet_out, packet, &packet_drops);
                } else {
                    packet_drops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let mut delay = engine
            .next_deadline_ms()
            .map(|deadline| Duration::from_millis(deadline.saturating_sub(now_ms)))
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(100));
        if engine.output_len() > 0 {
            // Egress queued behind a full packet channel:
            // poll capacity shortly instead of sleeping
            // until the next engine deadline.
            delay = delay.min(Duration::from_millis(1));
        }
        // Do not sleep while bridge/engine work is pending.
        let pending_work = flows.values().any(|flow| !flow.inbound.is_empty())
            || flows.keys().any(|id| engine.read_ready_len(*id) > 0);
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    Cmd::DialTcp { dst, binding, reply } => {
                        let Some(src_ip) = src_for(dst.ip()) else {
                            let _ = reply.send(Err(msg(format!(
                                "endpoint {tag}: no local address for {dst}"
                            ))));
                            continue;
                        };
                        if reply.is_closed() { continue; }
                        let local = (src_ip, binding.as_ref().map_or_else(&mut alloc_port, |b| b.0));
                        match engine.connect(local, (dst.ip(), dst.port()), now_ms) {
                            Some(id) => {
                                let (to_bridge, _from_stack) = mpsc::channel::<Vec<u8>>(1);
                                flows.insert(id, TcpFlow {
                                    tuple: Some((local, (dst.ip(), dst.port()))),
                                    on_close: binding.map(|(_, guard)| Box::new(move || drop(guard)) as Box<dyn FnOnce() + Send>),
                                    to_bridge,
                                    inbound: VecDeque::new(),
                                    held: VecDeque::new(),
                                    bridge_eof: false,
                                    notified_eof: false,
                                    close_write_sent: false,
                                    pending_read: VecDeque::new(),
                                    pending: Some(reply),
                                    deadline: Instant::now() + CONNECT_TIMEOUT,
                                });
                            }
                            None => {
                                let _ = reply.send(Err(msg(format!(
                                    "endpoint {tag}: connect to {dst} failed"
                                ))));
                            }
                        }
                    }
                    Cmd::RegisterUdp { reply } => {
                        if udp_regs.len() >= UDP_REGS_MAX {
                            if let Some(oldest) = udp_regs
                                .iter()
                                .min_by_key(|(_, reg)| reg.last_seen)
                                .map(|(port, _)| *port)
                            {
                                if let Some(reg) = udp_regs.remove(&oldest) {
                                    for actual in reg.mappings.values() {
                                        udp_port_owner.remove(actual);
                                    }
                                    packet_drops.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        let local_port = alloc_port();
                        let (tx, rx) = mpsc::channel(1024);
                        udp_regs.insert(
                            local_port,
                            UdpReg {
                                tx,
                                last_seen: Instant::now(),
                                sent: HashSet::new(),
                                sent_order: VecDeque::new(),
                                mappings: HashMap::new(),
                                mapping_order: VecDeque::new(),
                                evicted: 0,
                            },
                        );
                        let _ = reply.send(UdpRegistration { local_port, rx });
                    }
                    Cmd::SendUdp { local_port, dst, payload } => {
                        if let Ok(dst_ip) = dst.host.parse::<IpAddr>() {
                            // NAT mapping (sing-tun udp_nat.go):
                            // endpoint-independent reuses the base
                            // port; address-dependent allocates per
                            // destination address, address-and-port
                            // per destination address+port.
                            let mapping = stack_options.mapping();
                            let mut actual_port = local_port;
                            let taken: HashSet<u16> = udp_regs
                                .keys()
                                .copied()
                                .chain(udp_port_owner.keys().copied())
                                .collect();
                            if let Some(reg) = udp_regs.get_mut(&local_port) {
                                reg.last_seen = Instant::now();
                                let evicted_before = reg.evicted;
                                reg.record_sent((dst_ip, dst.port));
                                if reg.evicted > evicted_before {
                                    packet_drops.fetch_add(
                                        reg.evicted - evicted_before,
                                        Ordering::Relaxed,
                                    );
                                }
                                if mapping != NatBehavior::EndpointIndependent {
                                    let key = match mapping {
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
                                            if let Some(evicted) =
                                                reg.record_mapping(key, port)
                                            {
                                                udp_port_owner.remove(&evicted);
                                                packet_drops
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                            udp_port_owner.insert(port, local_port);
                                            port
                                        }
                                    };
                                }
                            }
                            if let Some(src_ip) = src_for(dst_ip) {
                                let packet = common::build_udp_packet(
                                    src_ip, actual_port, dst_ip, dst.port, &payload,
                                );
                                if !packet.is_empty() && packet.len() <= mtu && !suspended.load(Ordering::SeqCst) {
                                    send_packet_out(&packet_out, packet, &packet_drops);
                                }
                            }
                        }
                    }
                }
            }
            packet = inner_rx.recv() => {
                let Some(packet) = packet else { break };
                if suspended.load(Ordering::SeqCst) {
                    continue;
                }
                if flow_port.offer_return(&packet) {
                    continue;
                }
                if let Some(device) = system_device.as_ref().filter(|_| {
                    parse_ip(&packet).is_some_and(|parsed| local_ips.contains(&parsed.dst))
                }) {
                    let udp_ports: HashSet<u16> = udp_regs
                        .keys()
                        .copied()
                        .chain(udp_port_owner.keys().copied())
                        .collect();
                    let tcp_tuples: HashSet<TcpTuple> =
                        flows.values().filter_map(|flow| flow.tuple).collect();
                    if classify_inner(&packet, &local_ips, &udp_ports, &tcp_tuples)
                        == InnerRoute::System
                    {
                        send_packet_out(&device.write_tx, packet, &packet_drops);
                        continue;
                    }
                }
                handle_inner(
                    &tag, &local_ips, &mut engine, &mut flows, &flow_tx,
                    &mut udp_regs, &udp_port_owner, &mut udp_nat, &udp_reply_tx, &forwarder,
                    &stack_options, &packet_out, mtu, now_ms, packet, &suspended,
                    &packet_drops, &udp_gate,
                );
            }
            reply = udp_reply_rx.recv() => {
                if let Some(((client_ip, client_port), orig_dst, source, payload)) = reply {
                    if let Ok(mut src_ip) = source.host.parse::<IpAddr>() {
                        // Loopback-rewritten destination: present
                        // the reply from the tunnel address the
                        // client sent to.
                        if src_ip.is_loopback() && local_ips.contains(&orig_dst) {
                            src_ip = orig_dst;
                        }
                        if let Some(present) = forwarder
                            .as_ref()
                            .and_then(|forwarder| forwarder.reply_source.as_ref())
                        {
                            src_ip = present(src_ip, orig_dst);
                        }
                        let packet = common::build_udp_packet(
                            src_ip, source.port, client_ip, client_port, &payload,
                        );
                        if !packet.is_empty() && packet.len() <= mtu && !suspended.load(Ordering::SeqCst) {
                            send_packet_out(&packet_out, packet, &packet_drops);
                        }
                    }
                }
            }
            msg = flow_rx.recv() => {
                match msg {
                    Some(FlowMsg::Data(id, data, ack)) => {
                        if let Some(flow) = flows.get_mut(&id) {
                            // Never drop stream bytes at the
                            // cap: hold the chunk (unacked,
                            // so the bridge stops reading)
                            // until the service pass admits it.
                            flow.held.push_back((data, ack));
                            admit_held(flow);
                        }
                    }
                    Some(FlowMsg::Eof(id)) => {
                        if let Some(flow) = flows.get_mut(&id) {
                            flow.bridge_eof = true;
                        }
                    }
                    Some(FlowMsg::Abort(id)) => {
                        if flows.remove(&id).is_some() {
                            engine.abort(id, now_ms);
                        }
                    }
                    None => break,
                }
            }
            _ = tokio::time::sleep(if pending_work { Duration::ZERO } else { delay }) => {}
        }
    }
}

/// Own tunnel address rewritten to loopback for routed
/// server flows (adapter.JudgeHostFlow).
fn host_flow_dst(local_ips: &[IpAddr], dst: IpAddr) -> String {
    if local_ips.contains(&dst) {
        if dst.is_ipv6() {
            "::1".to_string()
        } else {
            "127.0.0.1".to_string()
        }
    } else {
        dst.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_inner(
    tag: &str,
    local_ips: &[IpAddr],
    engine: &mut TcpEngine,
    flows: &mut HashMap<ConnId, TcpFlow>,
    flow_tx: &mpsc::Sender<FlowMsg>,
    udp_regs: &mut HashMap<u16, UdpReg>,
    udp_port_owner: &HashMap<u16, u16>,
    udp_nat: &mut UdpNatMap,
    udp_reply_tx: &mpsc::Sender<UdpReply>,
    forwarder: &Option<Forwarder<impl ForwardContext>>,
    stack_options: &StackOptions,
    packet_out: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
    now_ms: u64,
    packet: Vec<u8>,
    suspended: &Arc<AtomicBool>,
    packet_drops: &Arc<AtomicU64>,
    udp_gate: &Arc<runtime::UdpGate>,
) {
    let Some(parsed) = parse_ip(&packet) else {
        return;
    };
    let payload = &packet[parsed.payload_offset.min(packet.len())..];
    if parsed.protocol == PROTO_UDP && payload.len() >= 8 {
        let src_port = u16::from_be_bytes([payload[0], payload[1]]);
        let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
        let base_port = if udp_regs.contains_key(&dst_port) {
            Some(dst_port)
        } else {
            udp_port_owner.get(&dst_port).copied()
        };
        if let Some(reg) = base_port.and_then(|port| udp_regs.get_mut(&port)) {
            // Filtering: unsolicited peers are dropped, not
            // forwarded (sing-tun udp_nat.go allowPeer).
            if reg.allows(stack_options.filtering(), parsed.src, src_port) {
                reg.last_seen = Instant::now();
                if reg
                    .tx
                    .try_send((
                        UdpAddr::new(parsed.src.to_string(), src_port),
                        payload[8..].to_vec(),
                    ))
                    .is_err()
                {
                    packet_drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            return;
        }
        if let Some(forwarder) = forwarder {
            // Server-side UDP NAT through the engine router.
            let client = (parsed.src, src_port);
            // NAT reply-channel table cap (udp_nat_max,
            // sing-tun default 16384): new clients beyond
            // the cap drop counted instead of minting
            // channels/tasks without bound.
            let nat_max = if forwarder.udp_nat_max == 0 {
                16384
            } else {
                forwarder.udp_nat_max as usize
            };
            if !udp_nat.contains_key(&client) && udp_nat.len() >= nat_max {
                packet_drops.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let Some(permit) = runtime::udp_dispatch_permit(udp_gate) else {
                packet_drops.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let orig_dst = parsed.dst;
            let reply_tx = udp_nat.entry(client).or_insert_with(|| {
                let (tx, mut rx) = mpsc::channel::<(UdpAddr, Vec<u8>)>(1024);
                let udp_reply_tx = udp_reply_tx.clone();
                runtime::spawn_scoped(async move {
                    while let Some((source, payload)) = rx.recv().await {
                        if udp_reply_tx
                            .send((client, orig_dst, source, payload))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                tx
            });
            let Some(engine) = forwarder.engine.router() else {
                return;
            };
            let inbound = forwarder.inbound.clone();
            let timeout = forwarder.udp_timeout;
            let nat_max = forwarder.udp_nat_max;
            let mapping = forwarder.udp_mapping;
            let filtering = forwarder.udp_filtering;
            let dst = UdpAddr::new(
                match &forwarder.dst_rewrite {
                    Some(rewrite) => rewrite(parsed.dst).to_string(),
                    None => host_flow_dst(local_ips, parsed.dst),
                },
                dst_port,
            );
            let user = forwarder
                .user_lookup
                .as_ref()
                .and_then(|lookup| lookup(parsed.src));
            let payload = payload[8..].to_vec();
            let sink = ReplySink::Channel(reply_tx.clone());
            runtime::spawn_scoped(async move {
                let _permit = permit;
                let _ = engine
                    .udp_forward_with_user(
                        &inbound,
                        client,
                        &dst,
                        &payload,
                        timeout,
                        mapping,
                        filtering,
                        nat_max,
                        sink,
                        user.as_deref(),
                    )
                    .await;
            });
            return;
        }
        // No registration and no forwarder: a stack address
        // answers ICMP port-unreachable like a host stack
        // instead of silently dropping.
        if local_ips.contains(&parsed.dst) {
            let reply = common::build_icmp_unreachable(&packet, true);
            if !reply.is_empty() && reply.len() <= mtu && !suspended.load(Ordering::SeqCst) {
                send_packet_out(packet_out, reply, packet_drops);
            }
        }
        return;
    }
    if parsed.protocol == PROTO_TCP && payload.len() >= 20 {
        let flags = payload[13];
        let syn = flags & 0x02 != 0;
        let ack = flags & 0x10 != 0;
        if syn && !ack {
            if let Some(forwarder) = forwarder {
                let src_port = u16::from_be_bytes([payload[0], payload[1]]);
                let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
                if let Some(id) = engine.accept_syn(&packet, now_ms) {
                    if let std::collections::hash_map::Entry::Vacant(entry) = flows.entry(id) {
                        let (to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(64);
                        entry.insert(TcpFlow {
                            tuple: None,
                            on_close: forwarder.engine.on_close(
                                SocketAddr::new(parsed.src, src_port),
                                SocketAddr::new(parsed.dst, dst_port),
                            ),
                            to_bridge,
                            inbound: VecDeque::new(),
                            held: VecDeque::new(),
                            bridge_eof: false,
                            notified_eof: false,
                            close_write_sent: false,
                            pending_read: VecDeque::new(),
                            pending: None,
                            deadline: Instant::now() + CONNECT_TIMEOUT,
                        });
                        // Bridge accepted flow to the engine router.
                        let stream = bridge_stream(id, from_stack, flow_tx.clone());
                        let Some(engine) = forwarder.engine.router() else {
                            return;
                        };
                        let target = Target {
                            host: match &forwarder.dst_rewrite {
                                Some(rewrite) => rewrite(parsed.dst).to_string(),
                                None => host_flow_dst(local_ips, parsed.dst),
                            },
                            port: dst_port,
                            network: "tcp".into(),
                            inbound: forwarder.inbound.clone(),
                            meta: common::TargetMeta {
                                source_ip: Some(parsed.src),
                                source_port: Some(src_port),
                                auth_user: forwarder
                                    .user_lookup
                                    .as_ref()
                                    .and_then(|lookup| lookup(parsed.src)),
                                ..Default::default()
                            },
                        };
                        let tag = tag.to_string();
                        runtime::spawn_scoped(async move {
                            match engine.dial(&target).await {
                                Ok(upstream) => {
                                    let (mut a_read, mut a_write) = tokio::io::split(stream);
                                    let (mut b_read, mut b_write) = tokio::io::split(upstream);
                                    let _ = tokio::join!(
                                        async {
                                            let _ =
                                                tokio::io::copy(&mut a_read, &mut b_write).await;
                                            let _ = b_write.shutdown().await;
                                        },
                                        async {
                                            let _ =
                                                tokio::io::copy(&mut b_read, &mut a_write).await;
                                            let _ = a_write.shutdown().await;
                                        },
                                    );
                                }
                                Err(_e) => {
                                    let _ = &tag;
                                }
                            }
                        });
                    }
                }
            }
            return;
        }
        engine.input(&packet, now_ms);
        return;
    }
    if parsed.protocol == PROTO_ICMPV4 || parsed.protocol == PROTO_ICMPV6 {
        let echo = matches!(
            (parsed.protocol, payload.first()),
            (PROTO_ICMPV4, Some(8)) | (PROTO_ICMPV6, Some(128))
        );
        if echo && payload.len() >= 8 {
            if local_ips.contains(&parsed.dst) {
                let reply = common::build_icmp_echo_reply(&packet);
                if !reply.is_empty() && reply.len() <= mtu && !suspended.load(Ordering::SeqCst) {
                    send_packet_out(packet_out, reply, packet_drops);
                }
            } else if let Some(forwarder) = forwarder {
                // Server endpoint ICMP: route through the
                // engine (direct ping port / flow outbound);
                // no fake reply when it cannot be carried.
                let identifier = u16::from_be_bytes([payload[4], payload[5]]);
                let sequence = u16::from_be_bytes([payload[6], payload[7]]);
                let data = payload[8..].to_vec();
                let Some(engine) = forwarder.engine.router() else {
                    return;
                };
                let inbound = forwarder.inbound.clone();
                let packet_out = packet_out.clone();
                let packet_drops = packet_drops.clone();
                let suspended = suspended.clone();
                let (src, dst) = (parsed.src, parsed.dst);
                runtime::spawn_scoped(async move {
                    if let Ok(Some(reply)) = engine
                        .icmp_echo(&inbound, src, dst, identifier, sequence, &data)
                        .await
                    {
                        if !reply.is_empty()
                            && reply.len() <= mtu
                            && !suspended.load(Ordering::SeqCst)
                        {
                            send_packet_out(&packet_out, reply, &packet_drops);
                        }
                    }
                });
            }
            return;
        }
        // Informational requests to a stack address are
        // answered locally (timestamp/information).
        if local_ips.contains(&parsed.dst) {
            let reply = common::build_icmp_info_reply(&packet);
            if !reply.is_empty() && reply.len() <= mtu && !suspended.load(Ordering::SeqCst) {
                send_packet_out(packet_out, reply, packet_drops);
            }
            return;
        }
        // ICMP errors: PMTU for inner TCP flows.
        engine.input_icmp(&packet, now_ms);
        return;
    }
    // Upper protocol the stack does not implement: generate
    // ICMP protocol-unreachable / parameter-problem.
    if !matches!(parsed.protocol, PROTO_TCP | PROTO_UDP) {
        let reply = common::build_icmp_protocol_unreachable(&packet);
        if !reply.is_empty() && reply.len() <= mtu && !suspended.load(Ordering::SeqCst) {
            send_packet_out(packet_out, reply, packet_drops);
        }
    }
}

/// Admit held bridge chunks under `FLOW_INBOUND_CAP`,
/// acking each admitted chunk (the ack releases the
/// bridge to read more). A chunk larger than the cap is
/// admitted into an empty buffer so progress never
/// depends on chunk size. Returns true if any admitted.
fn admit_held(flow: &mut TcpFlow) -> bool {
    let mut admitted = false;
    while let Some((data, _)) = flow.held.front() {
        if !flow.inbound.is_empty() && flow.inbound.len() + data.len() > FLOW_INBOUND_CAP {
            break;
        }
        let (data, ack) = flow.held.pop_front().unwrap();
        flow.inbound.extend(data);
        let _ = ack.send(());
        admitted = true;
    }
    admitted
}

/// Drain flow inbound bytes into the engine as its write
/// space allows; unaccepted tails stay queued.
fn drain_inbound(engine: &mut TcpEngine, id: ConnId, flow: &mut TcpFlow, now_ms: u64) {
    while !flow.inbound.is_empty() {
        let space = engine.write_space(id);
        if space == 0 {
            break;
        }
        let chunk: Vec<u8> = flow
            .inbound
            .drain(..flow.inbound.len().min(space).min(FLOW_INBOUND_CAP))
            .collect();
        let accepted = engine.write(id, &chunk, now_ms);
        if accepted < chunk.len() {
            for b in chunk[accepted..].iter().rev() {
                flow.inbound.push_front(*b);
            }
            break;
        }
    }
}

fn bridge_stream(
    id: ConnId,
    mut from_stack: mpsc::Receiver<Vec<u8>>,
    to_stack: mpsc::Sender<FlowMsg>,
) -> BoxStream {
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let (mut server_read, mut server_write) = tokio::io::split(server_side);
    // Stack -> client writer.
    let to_stack_abort = to_stack.clone();
    runtime::spawn_scoped(async move {
        while let Some(data) = from_stack.recv().await {
            if data.is_empty() {
                break;
            }
            if server_write.write_all(&data).await.is_err() {
                let _ = to_stack_abort.send(FlowMsg::Abort(id)).await;
                return;
            }
        }
        let _ = server_write.shutdown().await;
    });
    // Client -> stack reader, ack-gated: no further reads
    // (hence no writer progress past the duplex buffer)
    // until the stack admits the chunk under its inbound
    // cap. Separate task from the writer so a pending ack
    // can never be cancelled by the other direction.
    runtime::spawn_scoped(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match server_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = to_stack.send(FlowMsg::Eof(id)).await;
                    return;
                }
                Ok(n) => {
                    let (ack_tx, ack_rx) = oneshot::channel();
                    if to_stack
                        .send(FlowMsg::Data(id, buf[..n].to_vec(), ack_tx))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if ack_rx.await.is_err() {
                        // Flow gone (abort/reset): stop.
                        return;
                    }
                }
            }
        }
    });
    Box::pin(client_side)
}

/// Parse "10.0.0.2/24" style prefixes into (ip, bits).
pub fn parse_addresses(values: &[String]) -> Vec<(IpAddr, u8)> {
    values
        .iter()
        .filter_map(|value| match value.split_once('/') {
            Some((addr, bits)) => Some((addr.parse().ok()?, bits.parse().ok()?)),
            None => {
                let ip: IpAddr = value.parse().ok()?;
                Some((ip, if ip.is_ipv6() { 128 } else { 32 }))
            }
        })
        .collect()
}

/// First assignable address inside a per-user address pool
/// prefix (option/vpn.go BuildVPNAddressPools pools, handed
/// to each protocol server as UserAddressPools): a host
/// prefix is that exact address; a wider prefix allocates
/// first-fit over its host range, skipping assigned and
/// gateway addresses. None when the pool is exhausted.
pub fn user_pool_candidate(
    prefix: (IpAddr, u8),
    assigned: &std::collections::HashSet<IpAddr>,
    gateways: &[IpAddr],
) -> Option<IpAddr> {
    let (network, bits) = prefix;
    let max = if network.is_ipv4() { 32 } else { 128 };
    if bits >= max {
        return (!assigned.contains(&network) && !gateways.contains(&network)).then_some(network);
    }
    match network {
        IpAddr::V4(v4) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            let base = u32::from(v4) & mask;
            let broadcast = base | !mask;
            (base + 1..broadcast)
                .map(|raw| IpAddr::V4(std::net::Ipv4Addr::from(raw)))
                .find(|ip| !assigned.contains(ip) && !gateways.contains(ip))
        }
        IpAddr::V6(v6) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            let base = u128::from(v6) & mask;
            (1..=4096u128)
                .map(|offset| IpAddr::V6(std::net::Ipv6Addr::from(base + offset)))
                .find(|ip| !assigned.contains(ip) && !gateways.contains(ip))
        }
    }
}

#[cfg(test)]
mod on_demand_tests {
    use super::*;
    use adapter::Endpoint as _;

    #[tokio::test]
    async fn on_demand_starts_up_and_suspends_only_when_unreferenced() {
        let (packet_out_tx, _packet_out_rx) = mpsc::channel::<Vec<u8>>(16);
        let (handle, _inner_tx) = start_stack(
            "od".into(),
            vec![("10.9.0.2".parse().unwrap(), 24)],
            1400,
            Duration::from_secs(300),
            None,
            packet_out_tx,
            StackOptions {
                on_demand: true,
                ..Default::default()
            },
        )
        .unwrap();
        // EP2 at start: keep-idle default true, not suspended.
        assert!(!handle.on_demand_suspended());
        // Lease held: clearing keep-idle defers suspension.
        let conn = handle.listen_packet().await.unwrap();
        handle.set_keep_idle_connections(false);
        assert!(!handle.on_demand_suspended());
        drop(conn);
        assert!(handle.on_demand_suspended());
        // New activity resumes.
        let _conn = handle.listen_packet().await.unwrap();
        assert!(!handle.on_demand_suspended());
        // Restoring keep-idle also resumes after lease drop.
        drop(_conn);
        assert!(handle.on_demand_suspended());
        handle.set_keep_idle_connections(true);
        assert!(!handle.on_demand_suspended());
    }
}

#[cfg(test)]
mod system_bridge_tests {
    use super::*;

    fn tcp_packet(src: &str, src_port: u16, dst: &str, dst_port: u16, flags: u8) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTO_TCP;
        packet[12..16].copy_from_slice(&src.parse::<std::net::Ipv4Addr>().unwrap().octets());
        packet[16..20].copy_from_slice(&dst.parse::<std::net::Ipv4Addr>().unwrap().octets());
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = flags;
        packet
    }

    #[test]
    fn classify_inner_splits_stack_and_system() {
        let local: Vec<IpAddr> = vec!["10.0.0.2".parse().unwrap()];
        let udp_ports: HashSet<u16> = [49152].into_iter().collect();
        let tcp_tuples: HashSet<TcpTuple> = [(
            ("10.0.0.2".parse().unwrap(), 49153),
            ("10.0.0.1".parse().unwrap(), 443),
        )]
        .into_iter()
        .collect();
        let udp = |dst: &str, dst_port: u16| {
            common::build_udp_packet(
                "10.0.0.1".parse().unwrap(),
                53,
                dst.parse().unwrap(),
                dst_port,
                b"x",
            )
        };
        // Registered UDP NAT port and stack-dialed TCP tuple
        // replies stay in the userspace stack.
        assert_eq!(
            classify_inner(&udp("10.0.0.2", 49152), &local, &udp_ports, &tcp_tuples),
            InnerRoute::Stack
        );
        assert_eq!(
            classify_inner(
                &tcp_packet("10.0.0.1", 443, "10.0.0.2", 49153, 0x18),
                &local,
                &udp_ports,
                &tcp_tuples
            ),
            InnerRoute::Stack
        );
        // Host-owned traffic goes to the TUN: unregistered
        // UDP, TCP SYN to a kernel listener, ICMP echo.
        assert_eq!(
            classify_inner(&udp("10.0.0.2", 5353), &local, &udp_ports, &tcp_tuples),
            InnerRoute::System
        );
        assert_eq!(
            classify_inner(
                &tcp_packet("10.0.0.1", 40000, "10.0.0.2", 22, 0x02),
                &local,
                &udp_ports,
                &tcp_tuples
            ),
            InnerRoute::System
        );
        let mut icmp = tcp_packet("10.0.0.1", 0, "10.0.0.2", 0, 0);
        icmp[9] = PROTO_ICMPV4;
        icmp[20] = 8;
        assert_eq!(
            classify_inner(&icmp, &local, &udp_ports, &tcp_tuples),
            InnerRoute::System
        );
        // Non-local destinations stay for server forwarding,
        // even on a registered port.
        assert_eq!(
            classify_inner(&udp("10.0.0.9", 49152), &local, &udp_ports, &tcp_tuples),
            InnerRoute::Stack
        );
    }

    #[test]
    fn tcp_congestion_control_bbr_reaches_engine() {
        // EP1: reno/cubic/bbr all select a real engine
        // controller; "" is cubic (option/tcp_congestion.go).
        assert_eq!(congestion_control(""), CongestionControl::Cubic);
        assert_eq!(congestion_control("cubic"), CongestionControl::Cubic);
        assert_eq!(congestion_control("reno"), CongestionControl::Reno);
        assert_eq!(congestion_control("bbr"), CongestionControl::Bbr);
        let common = common::VpnCommon {
            tcp_congestion_control: "bbr".into(),
            system: true,
            name: "wg0".into(),
            ..Default::default()
        };
        let options = StackOptions::from_common(&common);
        assert_eq!(options.tcp_congestion_control, "bbr");
        // EP2/EP1: system carries name and gso default-on.
        let system = options.system.unwrap();
        assert_eq!(system.name, "wg0");
        assert!(system.gso);
        let common = common::VpnCommon {
            gso: Some(false),
            system: true,
            ..Default::default()
        };
        assert!(!StackOptions::from_common(&common).system.unwrap().gso);
        // Userspace: no system device, gso is a no-op.
        let common = common::VpnCommon {
            gso: Some(true),
            ..Default::default()
        };
        assert!(StackOptions::from_common(&common).system.is_none());
    }

    #[tokio::test]
    async fn system_invalid_name_errors_at_start() {
        let (packet_out_tx, _packet_out_rx) = mpsc::channel::<Vec<u8>>(16);
        let err = start_stack(
            "wg".into(),
            vec![("10.9.0.2".parse().unwrap(), 24)],
            1408,
            Duration::from_secs(300),
            None,
            packet_out_tx,
            StackOptions {
                system: Some(SystemDeviceOptions::resolve("bad/name", None)),
                ..Default::default()
            },
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("system interface"), "{err}");
        assert!(err.contains("bad/name"), "{err}");
    }
}

#[cfg(test)]
mod bounded_queue_tests {
    use super::*;

    fn flow_with_inbound(bytes: usize) -> TcpFlow {
        let (to_bridge, _from_stack) = mpsc::channel::<Vec<u8>>(1);
        TcpFlow {
            tuple: None,
            on_close: None,
            to_bridge,
            inbound: vec![1u8; bytes].into(),
            held: VecDeque::new(),
            bridge_eof: false,
            notified_eof: false,
            close_write_sent: false,
            pending_read: VecDeque::new(),
            pending: None,
            deadline: Instant::now() + CONNECT_TIMEOUT,
        }
    }

    #[test]
    fn held_chunks_backpressure_instead_of_dropping() {
        // Inbound at cap: a further chunk stays held and
        // unacked (writer backpressured), bytes intact;
        // once space frees it is admitted in order + acked.
        let mut flow = flow_with_inbound(FLOW_INBOUND_CAP);
        let (ack_tx, mut ack_rx) = oneshot::channel();
        flow.held.push_back((vec![2u8; 100], ack_tx));
        assert!(!admit_held(&mut flow));
        assert_eq!(flow.held.len(), 1);
        assert!(ack_rx.try_recv().is_err(), "not acked while held");
        flow.inbound.drain(..100);
        assert!(admit_held(&mut flow));
        assert!(flow.held.is_empty());
        assert_eq!(flow.inbound.len(), FLOW_INBOUND_CAP);
        assert_eq!(*flow.inbound.back().unwrap(), 2);
        assert!(ack_rx.try_recv().is_ok(), "acked on admission");
        // Oversize single chunk into an empty buffer still
        // progresses (no chunk-size deadlock).
        let mut flow = flow_with_inbound(0);
        let (ack_tx, _ack_rx) = oneshot::channel();
        flow.held
            .push_back((vec![3u8; FLOW_INBOUND_CAP + 1], ack_tx));
        assert!(admit_held(&mut flow));
        assert_eq!(flow.inbound.len(), FLOW_INBOUND_CAP + 1);
    }

    #[tokio::test]
    async fn bridge_reader_waits_for_admission_ack() {
        let (flow_tx, mut flow_rx) = mpsc::channel::<FlowMsg>(16);
        let (_to_bridge, from_stack) = mpsc::channel::<Vec<u8>>(16);
        let mut stream = bridge_stream(7, from_stack, flow_tx);
        stream.write_all(&vec![5u8; 32 * 1024]).await.unwrap();
        // First chunk arrives; without its ack no second
        // chunk may be read/sent.
        let first = flow_rx.recv().await.unwrap();
        let FlowMsg::Data(id, data, ack) = first else {
            panic!("expected data");
        };
        assert_eq!(id, 7);
        assert!(!data.is_empty());
        assert!(
            tokio::time::timeout(Duration::from_millis(200), flow_rx.recv())
                .await
                .is_err(),
            "reader must wait for the admission ack"
        );
        let _ = ack.send(());
        let second = tokio::time::timeout(Duration::from_secs(2), flow_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(second, FlowMsg::Data(7, _, _)));
    }

    #[test]
    fn packet_out_drops_are_counted() {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1);
        let drops = AtomicU64::new(0);
        send_packet_out(&tx, vec![1], &drops);
        send_packet_out(&tx, vec![2], &drops);
        send_packet_out(&tx, vec![3], &drops);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        assert_eq!(rx.try_recv().unwrap(), vec![1]);
        drop(rx);
        send_packet_out(&tx, vec![4], &drops);
        assert_eq!(drops.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn udp_reg_sent_and_mappings_evict_oldest_at_cap() {
        let (tx, _rx) = mpsc::channel(1);
        let mut reg = UdpReg {
            tx,
            last_seen: Instant::now(),
            sent: HashSet::new(),
            sent_order: VecDeque::new(),
            mappings: HashMap::new(),
            mapping_order: VecDeque::new(),
            evicted: 0,
        };
        for i in 0..(UDP_REG_SENT_MAX + 3) {
            reg.record_sent((IpAddr::from([10, (i / 256) as u8, (i % 256) as u8, 1]), 53));
        }
        assert_eq!(reg.sent.len(), UDP_REG_SENT_MAX);
        assert!(reg.evicted >= 3);
        let mut evicted_port = None;
        for i in 0..(UDP_REG_MAPPINGS_MAX + 1) {
            evicted_port = reg.record_mapping(
                (IpAddr::from([10, (i / 256) as u8, (i % 256) as u8, 1]), 53),
                40000 + i as u16,
            );
        }
        assert_eq!(reg.mappings.len(), UDP_REG_MAPPINGS_MAX);
        assert_eq!(evicted_port, Some(40000), "oldest mapping evicted");
    }
}
