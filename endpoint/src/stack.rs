//! Generic userspace inner stack for VPN endpoints.
//!
//! Reference (official sing-box): endpoints build a device via
//! `transport/device` + sing-tun stack (`protocol/masque/endpoint.go`
//! `newDeviceOptions`, same pattern in openvpn/openconnect/ikev2
//! endpoint wrappers): the endpoint is an outbound for tcp/udp
//! (DialContext/ListenPacket) and, for server endpoints, accepted
//! flows are handed to the router handler. Here the same shape is
//! reproduced with smoltcp: client-side dial + UDP NAT registrations,
//! server-side any-IP TCP accept bridged to `DialContext::dial`
//! (route rules apply with the endpoint tag as inbound) and UDP
//! forwarded through `DialContext::udp_forward`.
//!
//! Deviations: unsolicited inbound TCP is only accepted when a
//! forwarder is configured (server endpoints); ICMP echo is
//! answered by smoltcp only for stack addresses.
//!
//! Device options (option/{wireguard,masque,openvpn,
//! openconnect,ikev2}.go): `tcp_congestion_control` reno/cubic
//! select the smoltcp controller on inner TCP sockets ("" =
//! stack default, cubic; bbr errors at endpoint start),
//! `udp_mapping`/`udp_filtering` implement the sing-tun NAT
//! behaviors (endpoint-independent / address-dependent /
//! address-and-port-dependent) for client packet connections
//! and are forwarded to the engine NAT for server flows.

use adapter::{
    channel_pair, DialContext, FlowPort, FlowReturn, NatBehavior, PacketConn, ReplySink,
};
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use transport::stack::QueueDevice;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Inner-stack device options shared by all endpoints.
#[derive(Debug, Clone, Default)]
pub struct StackOptions {
    pub tcp_congestion_control: String,
    pub udp_mapping: String,
    pub udp_filtering: String,
}

impl StackOptions {
    pub fn from_common(common: &option::VpnCommon) -> Self {
        Self {
            tcp_congestion_control: common.tcp_congestion_control.clone(),
            udp_mapping: common.udp_mapping.clone(),
            udp_filtering: common.udp_filtering.clone(),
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
pub fn listen_problems(listen: &option::ListenOptions) -> Vec<String> {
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

/// Apply tcp_congestion_control to an inner TCP socket
/// (option/tcp_congestion.go). "" keeps the smoltcp default
/// (cubic with the socket-tcp-cubic feature); bbr is rejected
/// at endpoint start before any socket is created.
pub fn apply_congestion(socket: &mut tcp::Socket, algorithm: &str) {
    match algorithm {
        "reno" => socket.set_congestion_control(tcp::CongestionControl::Reno),
        "cubic" => socket.set_congestion_control(tcp::CongestionControl::Cubic),
        _ => {}
    }
}

type UdpNatMap = HashMap<(IpAddr, u16), mpsc::Sender<(UdpAddr, Vec<u8>)>>;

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
}

impl EndpointFlowPort {
    pub fn new(addresses: Vec<IpAddr>, mtu: usize, packet_out: mpsc::Sender<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            addresses,
            mtu,
            packet_out,
            returns: Mutex::new(Vec::new()),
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
        for packet in packets {
            self.packet_out
                .try_send(packet.clone())
                .map_err(|_| msg("endpoint packet queue full/closed"))?;
        }
        Ok(())
    }
}

/// Endpoint node handle: dial/listen_packet over the inner stack.
pub struct StackHandle {
    tag: String,
    cmd_tx: mpsc::Sender<Cmd>,
    addresses: Vec<IpAddr>,
    prefixes: Vec<(IpAddr, u8)>,
    mtu: usize,
    flow_port: Arc<EndpointFlowPort>,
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

    pub async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::DialTcp { dst, reply })
            .await
            .map_err(|_| msg(format!("endpoint {} is not ready yet", self.tag)))?;
        rx.await
            .map_err(|_| msg(format!("endpoint {} is not ready yet", self.tag)))?
    }

    pub async fn listen_packet(&self) -> Result<PacketConn, CoreError> {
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

impl adapter::Endpoint for StackHandle {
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
}

/// Forwarder for server endpoints: accepted inner flows go to the
/// engine router with the endpoint tag as inbound (official:
/// device handler -> router.NewConnectionEx).
pub struct Forwarder {
    pub engine: Arc<dyn DialContext>,
    pub inbound: String,
    pub udp_timeout: Duration,
    pub udp_nat_max: u32,
    pub udp_mapping: NatBehavior,
    pub udp_filtering: NatBehavior,
}

/// Start the inner stack. `packet_out` receives inner IP packets to
/// encapsulate; the returned sender accepts decapsulated inner
/// packets. Runs on a dedicated thread (smoltcp poll loop), same
/// structure as the tun inbound stack.
pub fn start_stack(
    tag: String,
    addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    udp_timeout: Duration,
    forwarder: Option<Forwarder>,
    packet_out: mpsc::Sender<Vec<u8>>,
    stack_options: StackOptions,
) -> (Arc<StackHandle>, mpsc::Sender<Vec<u8>>) {
    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(1024);
    let (inner_tx, inner_rx) = mpsc::channel::<Vec<u8>>(1024);
    let flow_port = EndpointFlowPort::new(
        addresses.iter().map(|(ip, _)| *ip).collect(),
        mtu,
        packet_out.clone(),
    );
    let handle = Arc::new(StackHandle {
        tag: tag.clone(),
        cmd_tx,
        addresses: addresses.iter().map(|(ip, _)| *ip).collect(),
        prefixes: addresses.clone(),
        mtu,
        flow_port: flow_port.clone(),
    });
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("endpoint stack runtime");
        runtime.block_on(run_stack(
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
        ));
    });
    (handle, inner_tx)
}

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
    last_seen: Instant,
    /// Destinations sent to, for address(-and-port)-dependent
    /// filtering (sing-tun udp_nat.go allowPeer).
    sent: HashSet<(IpAddr, u16)>,
    /// Mapping ports by destination key for address(-and-port)-
    /// dependent mapping; endpoint-independent uses the base port.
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

#[allow(clippy::too_many_arguments)]
async fn run_stack(
    tag: String,
    addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    udp_timeout: Duration,
    forwarder: Option<Forwarder>,
    packet_out: mpsc::Sender<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    mut inner_rx: mpsc::Receiver<Vec<u8>>,
    stack_options: StackOptions,
    flow_port: Arc<EndpointFlowPort>,
) {
    let local_ips: Vec<IpAddr> = addresses.iter().map(|(ip, _)| *ip).collect();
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
    iface.update_ip_addrs(|addrs| {
        for (ip, bits) in &addresses {
            let _ = addrs.push(IpCidr::new(IpAddress::from(*ip), *bits));
        }
    });
    for ip in &local_ips {
        match ip {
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
    // Actual mapping port -> base registration port.
    let mut udp_port_owner: HashMap<u16, u16> = HashMap::new();
    // Server UDP NAT reply channels keyed by client (ip, port):
    // replies are re-encapsulated as inner packets.
    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<((IpAddr, u16), UdpAddr, Vec<u8>)>(1024);
    let mut udp_nat: UdpNatMap = HashMap::new();
    let (flow_tx, mut flow_rx) = mpsc::channel::<FlowMsg>(1024);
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
        let now = SmolInstant::from_millis(started.elapsed().as_millis() as i64);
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
                                "endpoint {tag}: connect failed or timed out"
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
            if packet.len() <= mtu {
                let _ = packet_out.try_send(packet);
            }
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
                        let Some(src_ip) = src_for(dst.ip()) else {
                            let _ = reply.send(Err(msg(format!(
                                "endpoint {tag}: no local address for {dst}"
                            ))));
                            continue;
                        };
                        let mut socket = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                        );
                        apply_congestion(&mut socket, &stack_options.tcp_congestion_control);
                        let local = IpListenEndpoint {
                            addr: Some(IpAddress::from(src_ip)),
                            port: alloc_port(),
                        };
                        let remote = IpEndpoint::new(IpAddress::from(dst.ip()), dst.port());
                        if socket.connect(iface.context(), remote, local).is_err() {
                            let _ = reply.send(Err(msg(format!(
                                "endpoint {tag}: connect to {dst} failed"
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
                        udp_regs.insert(
                            local_port,
                            UdpReg {
                                tx,
                                last_seen: Instant::now(),
                                sent: HashSet::new(),
                                mappings: HashMap::new(),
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
                                reg.sent.insert((dst_ip, dst.port));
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
                                            reg.mappings.insert(key, port);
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
                                if !packet.is_empty() && packet.len() <= mtu {
                                    let _ = packet_out.try_send(packet);
                                }
                            }
                        }
                    }
                }
            }
            packet = inner_rx.recv() => {
                let Some(packet) = packet else { break };
                if flow_port.offer_return(&packet) {
                    continue;
                }
                handle_inner(
                    &tag, &mut device, &mut sockets, &mut flows, &flow_tx,
                    &mut udp_regs, &udp_port_owner, &mut udp_nat, &udp_reply_tx, &forwarder,
                    &stack_options, packet,
                );
            }
            reply = udp_reply_rx.recv() => {
                if let Some(((client_ip, client_port), source, payload)) = reply {
                    if let Ok(src_ip) = source.host.parse::<IpAddr>() {
                        let packet = common::build_udp_packet(
                            src_ip, source.port, client_ip, client_port, &payload,
                        );
                        if !packet.is_empty() && packet.len() <= mtu {
                            let _ = packet_out.try_send(packet);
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
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_inner(
    tag: &str,
    device: &mut QueueDevice,
    sockets: &mut SocketSet,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_tx: &mpsc::Sender<FlowMsg>,
    udp_regs: &mut HashMap<u16, UdpReg>,
    udp_port_owner: &HashMap<u16, u16>,
    udp_nat: &mut UdpNatMap,
    udp_reply_tx: &mpsc::Sender<((IpAddr, u16), UdpAddr, Vec<u8>)>,
    forwarder: &Option<Forwarder>,
    stack_options: &StackOptions,
    packet: Vec<u8>,
) {
    let Some(parsed) = transport::stack::parse_ip(&packet) else {
        return;
    };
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
            // Filtering: unsolicited peers are dropped, not
            // forwarded (sing-tun udp_nat.go allowPeer).
            if reg.allows(stack_options.filtering(), parsed.src, src_port) {
                reg.last_seen = Instant::now();
                let _ = reg.tx.try_send((
                    UdpAddr::new(parsed.src.to_string(), src_port),
                    payload[8..].to_vec(),
                ));
            }
            return;
        }
        if let Some(forwarder) = forwarder {
            // Server-side UDP NAT through the engine router.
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
            let engine = forwarder.engine.clone();
            let inbound = forwarder.inbound.clone();
            let timeout = forwarder.udp_timeout;
            let nat_max = forwarder.udp_nat_max;
            let mapping = forwarder.udp_mapping;
            let filtering = forwarder.udp_filtering;
            let dst = UdpAddr::new(parsed.dst.to_string(), dst_port);
            let payload = payload[8..].to_vec();
            let sink = ReplySink::Channel(reply_tx.clone());
            tokio::spawn(async move {
                let _ = engine
                    .udp_forward(
                        &inbound, client, &dst, &payload, timeout, mapping, filtering, nat_max,
                        sink,
                    )
                    .await;
            });
            return;
        }
    }
    if parsed.protocol == 6 && payload.len() >= 20 {
        let flags = payload[13];
        let syn = flags & 0x02 != 0;
        let ack = flags & 0x10 != 0;
        if syn && !ack {
            if let Some(forwarder) = forwarder {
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
                    apply_congestion(&mut socket, &stack_options.tcp_congestion_control);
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
                        // Bridge accepted flow to the engine router.
                        let stream = bridge_stream(handle, from_stack, flow_tx.clone());
                        let engine = forwarder.engine.clone();
                        let target = Target {
                            host: parsed.dst.to_string(),
                            port: dst_port,
                            network: "tcp".into(),
                            inbound: forwarder.inbound.clone(),
                            meta: common::TargetMeta {
                                source_ip: Some(parsed.src),
                                source_port: Some(src_port),
                                ..Default::default()
                            },
                        };
                        let tag = tag.to_string();
                        tokio::spawn(async move {
                            match engine.dial(&target).await {
                                Ok(upstream) => {
                                    let (mut a_read, mut a_write) = tokio::io::split(stream);
                                    let (mut b_read, mut b_write) = tokio::io::split(upstream);
                                    let _ = tokio::join!(
                                        tokio::io::copy(&mut a_read, &mut b_write),
                                        tokio::io::copy(&mut b_read, &mut a_write),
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
        }
    }
    device.rx.push_back(packet);
}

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
