//! Per-device socket reservations; no global exit mutation. Never fall through
//! to the device default on revocation, key rotation, or delayed stack output.
use super::*;
use std::{net::SocketAddr, sync::Mutex, time::Duration};
use ts_packetfilter::IpProto;
use ts_runtime::policy::{FlowPolicy, FlowRoute};

#[derive(Default)]
pub(super) struct Activity(Mutex<(Option<Instant>, u64, u64)>);
impl Activity {
    pub(super) fn snapshot(&self) -> (bool, u64, u64) {
        let (at, rx, tx) = *self.0.lock().unwrap();
        (
            at.is_some_and(|t| t.elapsed() < Duration::from_secs(45)),
            rx,
            tx,
        )
    }
}
type Socket = (IpProto, SocketAddr);
struct Binding {
    id: String,
    key: [u8; 32],
    destinations: BTreeSet<SocketAddr>,
    retired: Option<Instant>,
}
pub struct FlowLease {
    flows: Arc<Flows>,
    socket: Socket,
}
impl Drop for FlowLease {
    fn drop(&mut self) {
        if let Some(b) = self.flows.bindings.lock().unwrap().get_mut(&self.socket) {
            // Queued datagrams and TCP FINs may outlive the application handle.
            if self.socket.0 == IpProto::UDP {
                b.destinations.clear();
            }
            b.retired = Some(Instant::now());
        }
    }
}
impl FlowLease {
    pub fn permit(&self, remote: SocketAddr) -> crate::Result {
        let view = self.flows.view.read().unwrap();
        let mut bound = self.flows.bindings.lock().unwrap();
        let b = bound.get_mut(&self.socket).ok_or("missing flow")?;
        if self.socket.1.is_ipv6() != remote.is_ipv6()
            || self.flows.decide(&view, b, remote.ip()) == FlowRoute::Drop
        {
            return Err("exit unavailable for destination");
        }
        if b.destinations.len() >= 4096 && !b.destinations.contains(&remote) {
            return Err("exit UDP destination limit");
        }
        b.destinations.insert(remote);
        Ok(())
    }
    pub fn accepts(&self, remote: SocketAddr) -> bool {
        let view = self.flows.view.read().unwrap();
        let bound = self.flows.bindings.lock().unwrap();
        bound.get(&self.socket).is_some_and(|b| {
            b.destinations.contains(&remote)
                && self.flows.decide(&view, b, remote.ip()) != FlowRoute::Drop
        })
    }
}
pub(in crate::node) struct Flows {
    view: Arc<RwLock<Tables>>,
    services: Arc<RwLock<ServiceMap>>,
    lan: Arc<RwLock<Vec<ipnet::IpNet>>>,
    exclude_lan: bool,
    bindings: Mutex<BTreeMap<Socket, Binding>>,
}
impl Flows {
    pub(super) fn new(
        view: Arc<RwLock<Tables>>,
        services: Arc<RwLock<ServiceMap>>,
        lan: Arc<RwLock<Vec<ipnet::IpNet>>>,
        exclude_lan: bool,
    ) -> Self {
        Self {
            view,
            services,
            lan,
            exclude_lan,
            bindings: Default::default(),
        }
    }
    fn eligible(&self, p: &Peer) -> bool {
        p.online
            && p.offers_exit
            && p.expiry.is_none_or(|t| t > jiff::Timestamp::now())
            && self.services.read().unwrap().permits_exit(p)
    }
    fn decide(&self, view: &Tables, b: &Binding, ip: IpAddr) -> FlowRoute {
        if view
            .local
            .as_ref()
            .is_none_or(|l| l.expiry.is_some_and(|t| t <= jiff::Timestamp::now()))
            || view.exit.is_none()
        {
            return FlowRoute::Drop;
        }
        if subnet::lookup_route(&view.routes, ip).is_some_and(|r| r.prefix.prefix_len > 0) {
            return if view.route(ip).is_some() {
                FlowRoute::Normal
            } else {
                FlowRoute::Drop
            };
        }
        if ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_loopback()
            || view.blocks.iter().any(|p| p.contains(ip))
            || (self.exclude_lan && self.lan.read().unwrap().iter().any(|p| p.contains(&ip)))
        {
            return FlowRoute::Drop;
        }
        if let Ok(i) = view.peers.binary_search_by(|p| p.id.cmp(&b.id)) {
            let peer = &view.peers[i];
            if peer.key == b.key
                && self.eligible(peer)
                && peer
                    .routes
                    .iter()
                    .any(|p| p.prefix_len() == 0 && p.contains(&ip))
                && let Some(slot) = peer.slot
            {
                return FlowRoute::Via(slot);
            }
        }
        FlowRoute::Drop
    }
    pub(in crate::node) fn available(&self, proto: IpProto, local: SocketAddr) -> bool {
        let mut bindings = self.bindings.lock().unwrap();
        let key = (proto, local);
        if bindings
            .get(&key)
            .and_then(|b| b.retired)
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(120))
        {
            bindings.remove(&key);
        }
        !bindings.contains_key(&key)
    }
    pub(in crate::node) fn bind(
        self: &Arc<Self>,
        wanted: &str,
        proto: IpProto,
        local: SocketAddr,
    ) -> crate::Result<FlowLease> {
        let view = self.view.read().unwrap();
        if !view
            .local
            .as_ref()
            .is_some_and(|l| l.ips.contains(&local.ip()))
            || local.port() == 0
        {
            return Err("invalid flow source");
        }
        let candidate = if let Some(p) = view.peers.iter().find(|p| p.id == wanted) {
            p
        } else {
            let mut matches = view.peers.iter().filter(|p| {
                !wanted.is_empty()
                    && (p.hostname.eq_ignore_ascii_case(wanted)
                        || p.name
                            .trim_end_matches('.')
                            .eq_ignore_ascii_case(wanted.trim_end_matches('.'))
                        || wanted.parse::<IpAddr>().is_ok_and(|ip| p.ips.contains(&ip)))
            });
            let p = matches.next().ok_or("unknown exit")?;
            if matches.next().is_some() {
                return Err("ambiguous exit");
            }
            p
        };
        if !self.eligible(candidate) {
            return Err("offline, expired or unapproved exit");
        }
        let socket = (proto, local);
        let mut bound = self.bindings.lock().unwrap();
        if let Some(old) = bound.get(&socket)
            && old
                .retired
                .is_none_or(|t| t.elapsed() < Duration::from_secs(120))
        {
            return Err("flow port busy");
        }
        bound.insert(
            socket,
            Binding {
                id: candidate.id.clone(),
                key: candidate.key,
                destinations: Default::default(),
                retired: None,
            },
        );
        Ok(FlowLease {
            flows: self.clone(),
            socket,
        })
    }
    pub(super) fn return_owner(&self, p: &PacketInfo) -> Option<String> {
        let view = self.view.read().ok()?;
        let bound = self.bindings.lock().ok()?;
        let b = bound.get(&(p.ip_proto, (p.dst, p.port).into()))?;
        (matches!(self.decide(&view, b, p.src), FlowRoute::Via(_))
            && b.destinations.iter().any(|d| d.ip() == p.src))
        .then(|| b.id.clone())
    }
}
impl FlowPolicy for Flows {
    fn select(&self, packet: &[u8], inbound: bool) -> FlowRoute {
        use etherparse::{NetSlice, SlicedPacket, TransportSlice};
        if self.bindings.lock().unwrap().is_empty() {
            return FlowRoute::Normal;
        }
        let Ok(pkt) = SlicedPacket::from_ip(packet) else {
            return FlowRoute::Drop;
        };
        let (src, dst): (IpAddr, IpAddr) = match &pkt.net {
            Some(NetSlice::Ipv4(v)) => (
                v.header().source_addr().into(),
                v.header().destination_addr().into(),
            ),
            Some(NetSlice::Ipv6(v)) => (
                v.header().source_addr().into(),
                v.header().destination_addr().into(),
            ),
            _ => return FlowRoute::Drop,
        };
        let (proto, s, d) = match &pkt.transport {
            Some(TransportSlice::Tcp(t)) => (IpProto::TCP, t.source_port(), t.destination_port()),
            Some(TransportSlice::Udp(t)) => (IpProto::UDP, t.source_port(), t.destination_port()),
            _ => {
                return if matches!(pkt.ip_payload().map(|p| p.ip_number.0), Some(6 | 17)) {
                    FlowRoute::Drop
                } else {
                    FlowRoute::Normal
                };
            }
        };
        let (local, remote) = if inbound {
            (SocketAddr::new(dst, d), SocketAddr::new(src, s))
        } else {
            (SocketAddr::new(src, s), SocketAddr::new(dst, d))
        };
        let view = self.view.read().unwrap();
        let bound = self.bindings.lock().unwrap();
        let Some(b) = bound.get(&(proto, local)) else {
            return FlowRoute::Normal;
        };
        if !b.destinations.contains(&remote)
            || b.retired
                .is_some_and(|t| inbound || t.elapsed() > Duration::from_secs(30))
        {
            return FlowRoute::Drop;
        }
        self.decide(&view, b, remote.ip())
    }
    fn account(&self, slot: PeerId, inbound: bool, bytes: usize) {
        let view = self.view.read().unwrap();
        if let Some(&i) = view.by_slot.get(&slot) {
            let mut activity = view.peers[i].activity.0.lock().unwrap();
            activity.0 = Some(Instant::now());
            let counter = if inbound {
                &mut activity.1
            } else {
                &mut activity.2
            };
            *counter = counter.saturating_add(bytes as u64);
        }
    }
}
