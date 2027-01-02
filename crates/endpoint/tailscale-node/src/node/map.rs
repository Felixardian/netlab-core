//! Publish one immutable set of decisions per committed peer view.
use super::{
    LocalPolicy,
    services::{ServiceMap, ServicePeer},
};
use netlab_acl::{self as acl, AclDecision, AclQuery};
use netlab_endpoint_config::{ExitMode, NormalizedConfig};
use netlab_exit_node::{self as exit, ExitCandidate, ExitConfig, ExitDecision};
use netlab_magicdns::{self as dns, MagicDnsConfig, MagicDnsTable, PeerInfo};
use netlab_peer_state::{self as state, PeerEvent, PeerState, Phase};
use netlab_subnet_router::{self as subnet, IpNet, PeerRoutes, RouteTable, SubnetConfig};
use std::sync::Arc;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::RwLock,
    time::Instant,
};
use ts_control::{Node, NodeStatus};
use ts_packetfilter::PacketInfo;
use ts_runtime::policy::{NodePolicy, Routes};
use ts_transport::PeerId;
mod flow;
pub use flow::FlowLease;
use flow::{Activity, Flows};

#[derive(Clone)]
pub struct Peer {
    pub services: ServicePeer,
    pub(super) number: i64,
    pub(super) disco: Option<[u8; 32]>,
    pub(super) expiry: Option<jiff::Timestamp>,
    pub(super) caps: BTreeMap<String, Vec<String>>,
    pub id: String,
    pub hostname: String,
    pub name: String,
    pub key: [u8; 32],
    pub ips: [IpAddr; 2],
    pub online: bool,
    pub offers_exit: bool,
    pub active: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub key_expiry: i64,
    pub expired: bool,
    pub routes: Vec<ipnet::IpNet>,
    pub tags: Vec<String>,
    pub derp_region: Option<String>,
    slot: Option<PeerId>,
    activity: Arc<Activity>,
}

impl Peer {
    fn from_node(n: &Node) -> Self {
        Self {
            number: n.id,
            active: false,
            rx_bytes: 0,
            tx_bytes: 0,
            key_expiry: n.node_key_expiry.map_or(0, |t| t.as_second()),
            expired: false,
            tags: n.tags.clone(),
            routes: n.accepted_routes.clone(),
            derp_region: n.derp_region.map(|d| d.to_string()),
            slot: None,
            activity: Default::default(),
            disco: n.disco_key.map(|k| k.to_x25519_dalek().to_bytes()),
            expiry: n.node_key_expiry,
            caps: n.node_capabilities.clone(),
            services: Default::default(),
            id: n.stable_id.0.clone(),
            hostname: n.hostname.clone(),
            name: n.fqdn(false),
            key: n.node_key.to_x25519_dalek().to_bytes(),
            ips: addresses(n),
            online: matches!(n.status, NodeStatus::Online),
            offers_exit: n.accepted_routes.iter().any(|net| net.prefix_len() == 0),
        }
    }
}

/// One local owner. Opaque control data is encoded only by the DNS wire adapter.
#[derive(Default, Debug)]
pub struct MagicAnswer {
    pub ips: Vec<IpAddr>,
    pub records: Vec<(String, String)>,
}

pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(addr) => {
            let [a, b, c, d] = addr.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(addr) => {
            use std::fmt::Write;
            let mut name = String::with_capacity(72);
            for byte in addr.octets().into_iter().rev() {
                write!(name, "{:x}.{:x}.", byte & 15, byte >> 4).unwrap();
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

pub struct Snapshot {
    pub cert_domains: Vec<String>,
    pub ssh_policy: Option<std::sync::Arc<serde_json::Value>>,
    pub me: Peer,
    pub suffix: String,
    pub peers: Vec<Peer>,
    pub exit: Option<String>,
    pub dns: ts_control::DnsView,
}

#[derive(Clone)]
struct Local {
    me: Peer,
    accepted: Vec<ipnet::IpNet>,
    expiry: Option<jiff::Timestamp>,
    ips: [IpAddr; 2],
    suffix: String,
    tags: Vec<String>,
    id: String,
}

#[derive(Default)]
struct Tables {
    by_slot: BTreeMap<PeerId, usize>,
    peers: Vec<Peer>,
    samples: BTreeMap<String, ([u8; 32], u32, Instant)>,
    local: Option<Local>,
    names: MagicDnsTable,
    reverse: BTreeMap<String, String>,
    routes: RouteTable,
    blocks: Vec<IpNet>,
    exit: Option<ExitDecision>,
    states: BTreeMap<String, PeerState>,
    hosts: BTreeMap<IpAddr, Vec<String>>,
}

impl Tables {
    fn route(&self, ip: IpAddr) -> Option<&str> {
        let route = subnet::lookup_route(&self.routes, ip)?;
        if self
            .blocks
            .iter()
            .any(|block| block.prefix_len >= route.prefix.prefix_len && block.contains(ip))
        {
            return None;
        }
        Some(&route.peer_id)
    }
}

pub(super) struct Policy {
    start: Instant,
    listen: u16,
    services: Arc<RwLock<ServiceMap>>,
    pub(super) flows: Arc<Flows>,
    // A resumed node must get a fresh self map before a new flow may
    // use a cached authorization, or send a challenge on a stale writer.
    pub(super) resuming: tokio::sync::watch::Sender<bool>,
    pub(super) writer: RwLock<Option<ts_control::client::DnsWriter>>,
    dns: RwLock<Option<ts_control::DnsView>>,
    expected: tailscale::keys::NodePublicKey,
    local: LocalPolicy,
    lan: Arc<RwLock<Vec<ipnet::IpNet>>>,
    accept_dns: bool,
    accept_routes: bool,
    advertised: Vec<ipnet::IpNet>,
    exit: ExitConfig,
    selected: RwLock<Option<exit::ExitMode>>,
    pub(super) echo: super::management::Echo,
    tables: Arc<RwLock<Tables>>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodePolicy")
    }
}

fn prefix(net: ipnet::IpNet) -> IpNet {
    IpNet::new(net.network(), net.prefix_len())
}

fn addresses(n: &Node) -> [IpAddr; 2] {
    [
        n.tailnet_address.ipv4.addr().into(),
        n.tailnet_address.ipv6.addr().into(),
    ]
}

fn host(ip: IpAddr) -> IpNet {
    IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 })
}

fn tail_ranges() -> [IpNet; 2] {
    [
        IpNet::new(Ipv4Addr::new(100, 64, 0, 0).into(), 10),
        IpNet::new(
            Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0).into(),
            48,
        ),
    ]
}

impl Policy {
    pub(super) fn new(
        config: NormalizedConfig,
        local: LocalPolicy,
        expected: tailscale::keys::NodePublicKey,
    ) -> Self {
        let mode = match config.exit_mode {
            ExitMode::Off => exit::ExitMode::Off,
            ExitMode::Specific(id) => exit::ExitMode::Specific(id),
            ExitMode::Auto => exit::ExitMode::Auto,
        };
        let tables = Arc::new(RwLock::new(Tables::default()));
        let services = Arc::new(RwLock::new(ServiceMap::default()));
        let lan = Arc::new(RwLock::new(local.lan.clone()));
        let flows = Arc::new(Flows::new(
            tables.clone(),
            services.clone(),
            lan.clone(),
            config.exit_node_allow_lan_access,
        ));
        Self {
            start: Instant::now(),
            services,
            flows,
            resuming: tokio::sync::watch::channel(false).0,
            writer: Default::default(),
            dns: RwLock::default(),
            listen: config.listen_port,
            expected,
            lan,
            local,
            accept_routes: config.accept_routes,
            advertised: config
                .advertise_routes
                .iter()
                .map(|route| {
                    route
                        .parse::<ipnet::IpNet>()
                        .expect("normalized CIDR")
                        .trunc()
                })
                .collect(),
            accept_dns: config.accept_dns,
            selected: Default::default(),
            echo: Default::default(),
            exit: ExitConfig {
                mode,
                allow_lan_access: config.exit_node_allow_lan_access,
            },
            tables,
        }
    }

    #[cfg(any(unix, windows))]
    pub(super) fn set_key(&mut self, key: tailscale::keys::NodePublicKey) {
        self.expected = key;
    }

    pub(super) fn replace_lan(&self, lan: Vec<ipnet::IpNet>) -> crate::Result {
        if lan.iter().any(|n| n.prefix_len() == 0) || (self.exit.allow_lan_access && lan.is_empty())
        {
            return Err("invalid or missing host LAN prefixes");
        }
        *self.lan.write().map_err(|_| "LAN state unavailable")? = lan;
        Ok(())
    }

    fn mode(&self) -> exit::ExitMode {
        self.selected
            .read()
            .unwrap()
            .clone()
            .unwrap_or_else(|| self.exit.mode.clone())
    }

    pub(super) fn select_exit(&self, id: &str) -> crate::Result<Option<exit::ExitMode>> {
        let view = self.tables.read().unwrap();
        if view.exit.is_none() {
            return Err("no active map");
        }
        let mode = if id.is_empty() {
            exit::ExitMode::Off
        } else {
            if self.advertised.iter().any(|p| p.prefix_len() == 0) {
                return Err("cannot use and advertise an exit together");
            }
            let peer = view
                .peers
                .iter()
                .find(|p| p.id == id)
                .ok_or("exit peer not found")?;
            if !peer.offers_exit
                || !peer.online
                || !self.services.read().unwrap().permits_exit(peer)
            {
                return Err("exit unavailable");
            }
            exit::ExitMode::Specific(id.into())
        };
        Ok(self.selected.write().unwrap().replace(mode))
    }

    pub(super) fn restore_exit(&self, old: Option<exit::ExitMode>) {
        *self.selected.write().unwrap() = old;
    }

    pub(super) fn clear_rtt(&self) {
        if let Ok(mut t) = self.tables.write() {
            t.samples.clear();
        }
    }

    pub(super) fn invalidate(&self) {
        if let Ok(mut t) = self.tables.write() {
            *t = Tables::default();
            if let Some(i) = &self.local.ingress {
                i.routes(None, &[]);
            }
        }
    }

    pub(super) fn authorized(&self) -> bool {
        self.tables.read().is_ok_and(|t| {
            t.exit.is_some()
                && t.local.as_ref().is_some_and(|local| {
                    local
                        .expiry
                        .is_none_or(|until| until > jiff::Timestamp::now())
                })
        })
    }

    pub(super) fn snapshot(&self) -> Option<Snapshot> {
        let view = self.tables.read().ok()?;
        let local = view.local.as_ref()?;
        if local
            .expiry
            .is_some_and(|until| until <= jiff::Timestamp::now())
        {
            return None;
        }
        let dns = self
            .dns
            .read()
            .ok()?
            .clone()
            .unwrap_or_else(|| ts_control::DnsView {
                magic: true,
                search: vec![local.suffix.clone()],
                ..Default::default()
            });
        let services = self.services.read().ok()?;
        let mut me = local.me.clone();
        services.attach(&mut me, None);
        me.online = me.services.valid;
        let mut peers = view.peers.clone();
        for peer in &mut peers {
            services.attach(peer, Some(&me));
            peer.expired =
                peer.services.expired || peer.expiry.is_some_and(|t| t <= jiff::Timestamp::now());
            peer.online &= !peer.expired;
            (peer.active, peer.rx_bytes, peer.tx_bytes) = peer.activity.snapshot();
            peer.services
                .api
                .retain(|a| view.route(a.ip()) == Some(&peer.id));
            peer.services.send_to &= !peer.services.api.is_empty();
        }
        Some(Snapshot {
            cert_domains: if me.services.valid {
                services.domains.clone()
            } else {
                Vec::new()
            },
            ssh_policy: services.ssh_policy.clone(),
            me,
            suffix: local.suffix.clone(),
            peers,
            exit: view.exit.as_ref()?.active.clone(),
            dns,
        })
    }

    pub(super) fn resolve(&self, name: &str) -> Option<Vec<IpAddr>> {
        self.magic(name).map(|a| a.ips).filter(|v| !v.is_empty())
    }

    // Like sing-tailscale DNS.Preferred: a local zone owns even negative
    // answers. Expanding a short name, however, requires a positive address
    // or a split resolver. A default resolver alone is never a preference.
    pub(super) fn preferred_domain(&self, name: &str, search: bool) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if !self.accept_dns || name.is_empty() || name.parse::<IpAddr>().is_ok() {
            return false;
        }
        let view = self.tables.read().unwrap();
        let Some(local) = &view.local else {
            return false;
        };
        if view.exit.is_none() || local.expiry.is_some_and(|t| t <= jiff::Timestamp::now()) {
            return false;
        }
        let config = self.dns.read().unwrap();
        let magic = config.as_ref().is_none_or(|c| c.magic);
        let matches = |q: &str, expanded: bool| {
            let exact = |s: &str| q.eq_ignore_ascii_case(s.trim_end_matches('.'));
            let suffix = |s: &str| {
                let s = s.trim_end_matches('.');
                s.is_empty()
                    || exact(s)
                    || q.strip_suffix(s)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            };
            if magic
                && (exact(&local.me.name)
                    || view.names.records.contains_key(q)
                    || (!expanded && view.reverse.contains_key(q)))
            {
                return true;
            }
            if let Some(c) = &*config
                && (c.extra.iter().any(|(owner, _)| exact(owner))
                    || (!expanded && c.records.iter().any(|(owner, _, _)| exact(owner))))
            {
                return true;
            }
            if magic && !local.suffix.is_empty() && suffix(&local.suffix) {
                return !expanded;
            }
            let mut forward = false;
            if let Some(c) = &*config {
                for (zone, servers) in &c.routes {
                    if suffix(zone) {
                        if servers.is_empty() {
                            return !expanded;
                        }
                        forward = true;
                    }
                }
            }
            forward
        };
        if matches(&name, false) {
            return true;
        }
        if !search || name.contains('.') {
            return false;
        }
        let domains = config
            .as_ref()
            .map_or(std::slice::from_ref(&local.suffix), |c| c.search.as_slice());
        domains.iter().any(|d| {
            let d = d.trim_end_matches('.');
            !d.is_empty() && matches(&format!("{name}.{}", d.to_ascii_lowercase()), true)
        })
    }

    pub(super) fn preferred_address(&self, ip: IpAddr) -> bool {
        let view = self.tables.read().unwrap();
        let Some(local) = &view.local else {
            return false;
        };
        local.expiry.is_none_or(|t| t > jiff::Timestamp::now())
            && !local.ips.contains(&ip)
            && subnet::lookup_route(&view.routes, ip).is_some_and(|r| r.prefix.prefix_len > 0)
            && view.route(ip).is_some_and(|id| id != local.id)
    }

    pub(super) fn magic(&self, name: &str) -> Option<MagicAnswer> {
        let t = self.tables.read().ok()?;
        let local = t.local.as_ref()?;
        if local
            .expiry
            .is_some_and(|until| until <= jiff::Timestamp::now())
            || !self.accept_dns
            || t.exit.is_none()
        {
            return None;
        }
        let dns = self.dns.read().ok()?;
        let q = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let matches = |domain: &str| q.eq_ignore_ascii_case(domain.trim_end_matches('.'));
        let mut answer = MagicAnswer::default();
        if let Some(config) = dns.as_ref() {
            for (domain, ip) in &config.extra {
                if matches(domain) {
                    answer.ips.push(*ip);
                }
            }
            for (domain, ty, data) in &config.records {
                if matches(domain) {
                    answer.records.push((ty.clone(), data.clone()));
                }
            }
        }
        if dns.as_ref().is_none_or(|c| c.magic) {
            if answer.ips.is_empty() {
                answer.ips = if matches(&local.me.name) {
                    local.ips.to_vec()
                } else {
                    dns::lookup(&t.names, name).unwrap_or_default()
                };
            }
            if let Some(target) = t.reverse.get(&q) {
                if !target.is_empty()
                    && !answer
                        .records
                        .iter()
                        .any(|(ty, _)| ty.eq_ignore_ascii_case("PTR"))
                {
                    answer.records.push(("PTR".into(), target.clone()));
                }
                return Some(answer);
            }
        }
        (!answer.ips.is_empty() || !answer.records.is_empty()).then_some(answer)
    }

    /// Match the reference resolver's underlay choice only for ordinary
    /// unrouted public destinations. A blocked or withdrawn exit is not a
    /// reason to bypass the overlay, even if route() currently returns None.
    pub(super) fn public_resolver(&self, ip: IpAddr) -> bool {
        if !self.accept_dns
            || !matches!(self.mode(), exit::ExitMode::Off)
            || !self.authorized()
            || tail_ranges().iter().any(|p| p.contains(ip))
        {
            return false;
        }
        let public = match ip {
            IpAddr::V4(a) => {
                !a.is_private()
                    && !a.is_loopback()
                    && !a.is_link_local()
                    && (1..224).contains(&a.octets()[0])
            }
            IpAddr::V6(a) => a.segments()[0] & 0xe000 == 0x2000,
        };
        public
            && self.tables.read().is_ok_and(|t| {
                t.exit.is_some()
                    && t.peers
                        .iter()
                        .chain(t.local.iter().map(|l| &l.me))
                        .all(|peer| {
                            !peer.ips.contains(&ip)
                                && !peer
                                    .routes
                                    .iter()
                                    .any(|p| p.prefix_len() > 0 && p.contains(&ip))
                        })
                    && !t.blocks.iter().any(|prefix| prefix.contains(ip))
                    && subnet::lookup_route(&t.routes, ip).is_none()
            })
    }

    pub(super) fn specific(&self, ip: IpAddr) -> bool {
        self.tables.read().is_ok_and(|v| {
            subnet::lookup_route(&v.routes, ip).is_some_and(|r| r.prefix.prefix_len > 0)
        })
    }
    pub(super) fn route(&self, ip: IpAddr) -> Option<String> {
        let view = self.tables.read().ok()?;
        if view
            .local
            .as_ref()?
            .expiry
            .is_some_and(|until| until <= jiff::Timestamp::now())
        {
            return None;
        }
        // Rebind can precede the next control map. New LAN exclusions
        // take effect immediately, the next route install retires old ones.
        if view.exit.as_ref().is_some_and(|e| e.lan_access)
            && !view.hosts.contains_key(&ip)
            && self.lan.read().ok()?.iter().any(|n| n.contains(&ip))
        {
            return None;
        }
        view.route(ip).map(str::to_owned)
    }

    pub(super) fn exit(&self) -> ExitDecision {
        self.tables
            .read()
            .ok()
            .and_then(|t| t.exit.clone())
            .unwrap_or_else(|| exit::decide(&[], &self.exit, None))
    }

    pub(super) fn peer_state(&self, id: &str) -> Option<PeerState> {
        let peer = self.tables.read().ok()?.states.get(id).copied()?;
        Some(state::step(
            peer,
            PeerEvent::Tick {
                now: self.start.elapsed().as_secs(),
            },
        ))
    }

    // The control plane must approve the same prefix we offered. A default
    // never implicitly opens the host LAN or other tailnet destinations.
    fn serves(&self, local: &Local, dst: IpAddr) -> bool {
        if local.ips.contains(&dst) {
            return true;
        }
        if dst.is_unspecified()
            || dst.is_loopback()
            || dst.is_multicast()
            || tail_ranges().iter().any(|p| p.contains(dst))
        {
            return false;
        }
        self.advertised.iter().any(|p| {
            p.contains(&dst)
                && local.accepted.contains(p)
                && (p.prefix_len() != 0
                    || (!self
                        .lan
                        .read()
                        .unwrap()
                        .iter()
                        .any(|lan| lan.contains(&dst))
                        && match dst {
                            IpAddr::V4(v) => {
                                !v.is_private() && !v.is_link_local() && !v.is_broadcast()
                            }
                            IpAddr::V6(v) => !v.is_unicast_link_local(),
                        }))
        })
    }

    fn relayers(&self) -> Vec<[u8; 32]> {
        let Some(view) = self.snapshot() else {
            return Vec::new();
        };
        if !view.me.services.valid || view.me.caps.contains_key("disable-relay-server") {
            return Vec::new();
        }
        view.peers
            .into_iter()
            .filter(|peer| peer.services.relay)
            .filter_map(|peer| peer.disco)
            .collect()
    }

    #[cfg(test)]
    pub(super) fn inbound(&self, src: IpAddr, dst: IpAddr, port: u16) -> AclDecision {
        self.check_source(src, dst, port, None)
    }
    fn check_source(&self, src: IpAddr, dst: IpAddr, port: u16, flow: Option<&str>) -> AclDecision {
        let Ok(view) = self.tables.read() else {
            return AclDecision::default();
        };
        let Some(local) = &view.local else {
            return AclDecision::default();
        };
        if local
            .expiry
            .is_some_and(|until| until <= jiff::Timestamp::now())
            || !self.serves(local, dst)
            || src.is_ipv4() != dst.is_ipv4()
        {
            return AclDecision::default();
        }
        let Some(owner) = flow.or_else(|| view.route(src)) else {
            return AclDecision::default();
        };
        // Never give an arbitrary routed source the router's identity.
        let tags = view.hosts.get(&src);
        let query = AclQuery {
            src_ip: src,
            src_tags: tags.cloned().unwrap_or_default(),
            src_groups: tags
                .and_then(|_| self.local.groups.get(owner))
                .cloned()
                .unwrap_or_default(),
            dst_ip: dst,
            dst_tags: if local.ips.contains(&dst) {
                local.tags.clone()
            } else {
                vec![]
            },
            dst_port: port,
        };
        let dst_groups = self
            .local
            .groups
            .get(&local.id)
            .filter(|_| local.ips.contains(&dst))
            .map(Vec::as_slice)
            .unwrap_or_default();
        acl::evaluate_with_dst_groups(&self.local.rules, &query, dst_groups)
    }

    fn build(
        &self,
        previous: &Tables,
        local: Local,
        peers: &[(PeerId, &Node)],
    ) -> (Tables, Routes) {
        let mut next = Tables {
            local: Some(local.clone()),
            ..Default::default()
        };
        let now = self.start.elapsed().as_secs();
        let mut ids = BTreeMap::new();
        let mut candidates = Vec::new();
        let mut records = Vec::new();
        let mut approved = Vec::new();
        let mut owners = BTreeSet::from(local.ips);
        let mut reserved = Vec::from(tail_ranges());
        reserved.extend(local.ips.map(host));
        let mut sorted = peers.to_vec();
        sorted.sort_by_key(|(_, p)| &p.stable_id);
        for (slot, p) in sorted {
            let id = &p.stable_id.0;
            let ips = addresses(p);
            if id.is_empty()
                || id == &local.id
                || ids.insert(id.clone(), slot).is_some()
                || ips
                    .iter()
                    .any(|ip| ip.is_unspecified() || !owners.insert(*ip))
            {
                // No arbitrary winner for ambiguous identity/address ownership.
                return (
                    Tables {
                        local: Some(local),
                        ..Default::default()
                    },
                    Routes::default(),
                );
            }
            let expired = p
                .node_key_expiry
                .is_some_and(|until| until <= jiff::Timestamp::now());
            let online = !expired && matches!(p.status, NodeStatus::Online);
            let reachable = !expired && !matches!(p.status, NodeStatus::Offline(_));
            let old = previous.states.get(id).copied().unwrap_or_default();
            let mut lifecycle = if old.phase == Phase::Online {
                state::step(old, PeerEvent::Tick { now })
            } else {
                state::step(old, PeerEvent::Seen { now })
            };
            // Control presence is not a successful WireGuard handshake.
            if !reachable {
                lifecycle.phase = Phase::Offline;
            }
            next.states.insert(id.clone(), lifecycle);
            let allowed: Vec<_> = p.accepted_routes.iter().copied().map(prefix).collect();
            let offers_exit = allowed.iter().any(|net| net.prefix_len == 0);
            let mut peer = Peer::from_node(p);
            peer.online = online;
            peer.slot = Some(slot);
            if let Ok(i) = previous.peers.binary_search_by(|p| p.id.cmp(id))
                && previous.peers[i].key == peer.key
            {
                peer.activity = previous.peers[i].activity.clone();
            }
            next.by_slot.insert(slot, next.peers.len());
            if online
                && offers_exit
                && let Some(sample) = previous.samples.get(id)
                && sample.0 == peer.key
                && sample.2.elapsed().as_secs() < 60
            {
                next.samples.insert(id.clone(), *sample);
            }
            next.peers.push(peer);
            candidates.push(ExitCandidate {
                peer_id: id.clone(),
                name: p.hostname.clone(),
                online,
                offers_exit,
                latency_ms: next.samples.get(id).map(|s| s.1),
                tags: p.tags.clone(),
            });
            records.push(PeerInfo {
                name: p.fqdn(false),
                dns_name: p.fqdn(false),
                ipv4: Some(p.tailnet_address.ipv4.addr()),
                ipv6: Some(p.tailnet_address.ipv6.addr()),
                online,
                tags: p.tags.clone(),
            });
            for ip in ips {
                reserved.push(host(ip));
                if reachable && allowed.contains(&host(ip)) {
                    next.hosts.insert(ip, p.tags.clone());
                }
            }
            approved.push((id, ips, allowed, reachable));
        }
        // Tombstones survive one update. Never accumulate unbounded history.
        for (id, old) in &previous.states {
            if !ids.contains_key(id) && old.phase != Phase::Removed {
                next.states
                    .insert(id.clone(), state::step(*old, PeerEvent::NetmapRemoved));
            }
        }
        let current = previous.exit.as_ref().and_then(|e| e.active.as_deref());
        let mut config = self.exit.clone();
        let selected = self.selected.read().unwrap().clone();
        if let Some(mode) = selected {
            // RPC selections are stable IDs only. Do not retarget a withdrawn ID by alias.
            config.mode = mode;
        } else if let exit::ExitMode::Specific(wanted) = &self.exit.mode {
            // Exact stable IDs take precedence. Ambiguous aliases fail closed.
            let mut matches = next.peers.iter().filter(|p| {
                p.hostname.eq_ignore_ascii_case(wanted)
                    || p.name.eq_ignore_ascii_case(wanted.trim_end_matches('.'))
                    || wanted.parse::<IpAddr>().is_ok_and(|ip| p.ips.contains(&ip))
            });
            if !ids.contains_key(wanted)
                && let Some(first) = matches.next()
                && matches.next().is_none()
            {
                config.mode = exit::ExitMode::Specific(first.id.clone());
            }
        }
        let selected = exit::decide(&candidates, &config, current);
        for peer in std::iter::once(&local.me).chain(&next.peers) {
            for ip in peer.ips {
                let name = next
                    .reverse
                    .entry(reverse_name(ip))
                    .or_insert_with(|| peer.name.clone());
                if !name.eq_ignore_ascii_case(&peer.name) {
                    // Ambiguous ownership is local NODATA, never an arbitrary peer.
                    name.clear();
                }
            }
        }
        next.names = dns::build_table(
            &records,
            &MagicDnsConfig {
                // Use each peer's own FQDN, including nodes shared across suffixes.
                tailnet_suffix: String::new(),
                accept_dns: self.accept_dns,
                search_domains: vec![local.suffix.clone()],
                extra_records: vec![],
            },
        );
        next.blocks = reserved
            .iter()
            .copied()
            .filter(|net| {
                !next.hosts.contains_key(&net.addr) || net.prefix_len < host(net.addr).prefix_len
            })
            .collect();
        let lan = self.lan.read().unwrap();
        if selected.lan_access {
            next.blocks.extend(lan.iter().copied().map(prefix));
        }
        let mut hosts = Vec::new();
        let mut subnets = Vec::new();
        for (id, ips, allowed, reachable) in approved {
            if !reachable {
                continue;
            }
            let is_exit = selected.active.as_ref() == Some(id);
            let mut direct = PeerRoutes {
                peer_id: id.clone(),
                advertised: vec![],
                online: true,
                is_exit_node: is_exit,
            };
            let mut extra = direct.clone();
            for net in allowed {
                if ips.map(host).contains(&net) || (net.prefix_len == 0 && is_exit) {
                    direct.advertised.push(net);
                } else if net.prefix_len > 0 {
                    extra.advertised.push(net);
                }
            }
            hosts.push(direct);
            subnets.push(extra);
        }
        // accept_routes controls subnet imports only. Host routes and explicitly
        // selected, family-approved defaults are independent of that switch.
        let base = SubnetConfig {
            accept_routes: true,
            advertise_routes: vec![],
            local_subnets: vec![],
        };
        next.routes = subnet::build_routes(&hosts, &base);
        if selected.lan_access {
            reserved.extend(lan.iter().copied().map(prefix));
        }
        let imports = subnet::build_routes(
            &subnets,
            &SubnetConfig {
                accept_routes: self.accept_routes,
                local_subnets: reserved,
                ..base
            },
        );
        next.routes.routes.extend(imports.routes);
        next.routes.conflicts.extend(imports.conflicts);
        next.exit = Some(selected);
        let wire = |n: IpNet| ipnet::IpNet::new(n.addr, n.prefix_len).ok();
        let forward = next
            .routes
            .routes
            .iter()
            .filter_map(|r| Some((wire(r.prefix)?, *ids.get(&r.peer_id)?)))
            .collect();
        let block = next.blocks.iter().copied().filter_map(wire).collect();
        (next, Routes { forward, block })
    }
}

impl NodePolicy for Policy {
    fn overlay_ready(&self, output: super::OverlayOutput) {
        self.echo.bind(output.clone());
        if let Some(i) = &self.local.ingress {
            i.ready(output);
        }
    }
    fn stack_output(&self, packet: &[u8]) {
        if let Some(i) = &self.local.ingress {
            i.stack_output(packet);
        }
    }
    fn derp_map(&self, map: &mut Option<ts_control::DerpMap>, first: bool) {
        self.local
            .derp
            .project(map, first, self.local.relay.as_deref());
    }
    fn home_derp(&self) -> Option<ts_derp::RegionId> {
        self.local.derp.home()
    }
    fn dns_writer(&self, writer: ts_control::client::DnsWriter) {
        if let Ok(mut current) = self.writer.write() {
            *current = Some(writer);
        }
    }
    fn flow_policy(&self) -> Option<Arc<dyn ts_runtime::policy::FlowPolicy>> {
        Some(self.flows.clone())
    }
    fn host_info<'a>(&'a self, host: &mut ts_control_serde::HostInfo<'a>) {
        self.local.advertisement.apply(host);
        host.routable_ips = (!self.advertised.is_empty()).then(|| self.advertised.clone());
        host.peer_relay = self.local.relay.is_some();
    }
    fn intercept(&self, packet: &[u8], output: &super::OverlayOutput) -> bool {
        if self.echo.receive(packet) {
            return true;
        }
        self.local
            .ingress
            .as_ref()
            .is_some_and(|i| i.consume(packet, output))
    }
    fn allocate_relay(&self, sender: [u8; 32], body: &[u8]) -> Option<Vec<u8>> {
        let relay = self.local.relay.as_ref()?;
        if !self.relayers().contains(&sender) {
            return None;
        }
        relay.allocate(sender, body)
    }
    fn observe_map(&self, frame: &ts_control_serde::MapResponse<'_>, first: bool) {
        if let Ok(mut services) = self.services.write() {
            services.update(frame, first);
        }
        if let Some(relay) = &self.local.relay {
            if first {
                relay.retain(&[]);
            } else if frame.packet_filter.is_some()
                || !frame.packet_filters.is_empty()
                || frame.peers_removed.is_some()
                || frame.peers.is_some()
                || frame.peers_changed.is_some()
            {
                relay.retain(&self.relayers());
            }
        }
    }
    fn listen_port(&self) -> u16 {
        self.listen
    }
    fn map_port(
        &self,
        network: slice_underlay::Underlay,
        port: u16,
    ) -> Option<tokio::sync::watch::Receiver<Option<std::net::SocketAddr>>> {
        Some(super::portmap_io::start(network, port))
    }
    fn dns(&self, dns: ts_control::DnsView) {
        if let Ok(mut view) = self.dns.write() {
            *view = Some(dns);
        }
    }
    fn probe_exits(&self) -> bool {
        matches!(self.mode(), exit::ExitMode::Auto)
    }
    fn rtt(&self, peer: &Node, sample: Option<std::time::Duration>) -> bool {
        let Ok(mut t) = self.tables.write() else {
            return false;
        };
        let id = &peer.stable_id.0;
        let key = peer.node_key.to_x25519_dalek().to_bytes();
        if !self.probe_exits()
            || !t
                .peers
                .iter()
                .any(|p| p.id == *id && p.key == key && p.online && p.offers_exit)
        {
            return false;
        }
        if let Some(d) = sample {
            let ms = d.as_millis().clamp(1, u32::MAX as u128) as u32;
            t.samples.insert(id.clone(), (key, ms, Instant::now()));
            true
        } else {
            t.samples.remove(id).is_some()
        }
    }

    fn rebuild(&self, update: Option<&Node>, peers: &[(PeerId, &Node)]) -> Routes {
        let Ok(mut view) = self.tables.write() else {
            return Routes::default();
        };
        if let Some(n) = update
            && (n.node_key != self.expected
                || n.stable_id.0.is_empty()
                || addresses(n).iter().any(IpAddr::is_unspecified))
        {
            *view = Tables::default();
            if let Some(ingress) = &self.local.ingress {
                ingress.routes(None, &[]);
            }
            if let Some(relay) = &self.local.relay {
                relay.retain(&[]);
            }
            return Routes::default();
        }
        let local = update
            .map(|n| Local {
                me: Peer::from_node(n),
                accepted: n.accepted_routes.iter().map(ipnet::IpNet::trunc).collect(),
                expiry: n.node_key_expiry,
                ips: addresses(n),
                suffix: n.tailnet.clone().unwrap_or_default(),
                tags: n.tags.clone(),
                id: n.stable_id.0.clone(),
            })
            .or_else(|| view.local.clone());
        let Some(local) = local else {
            return Routes::default();
        };
        let ips = local.ips;
        let (next, routes) = self.build(&view, local, peers);
        if let Some(ingress) = self.local.ingress.as_ref().filter(|i| i.wants_routes()) {
            let prefixes: Vec<_> = routes.forward.iter().map(|(net, _)| *net).collect();
            ingress.routes(Some(ips), &prefixes);
        }
        *view = next;
        if update.is_some() && view.exit.is_some() && self.writer.read().unwrap().is_some() {
            self.resuming.send_replace(false);
        }
        drop(view);
        if let Some(relay) = &self.local.relay {
            relay.retain(&self.relayers());
        }
        routes
    }

    fn allow(&self, packet: &PacketInfo) -> bool {
        // The data plane has already authenticated the exact reverse tuple.
        let flow = self.flows.return_owner(packet);
        if !self
            .check_source(packet.src, packet.dst, packet.port, flow.as_deref())
            .allowed
        {
            return false;
        }
        // The dataplane calls this only after authenticated decryption,
        // source ownership and control rules. A map's Online bit alone is
        // never handshake evidence. Record at most one sighting per second.
        let now = self.start.elapsed().as_secs();
        let owner = {
            let Ok(view) = self.tables.read() else {
                return false;
            };
            let Some(id) = flow.as_deref().or_else(|| view.route(packet.src)) else {
                return false;
            };
            if view
                .states
                .get(id)
                .is_some_and(|s| s.phase == Phase::Online && s.last_seen == Some(now))
            {
                return true;
            }
            id.to_owned()
        };
        let Ok(mut view) = self.tables.write() else {
            return false;
        };
        let Some(peer) = view.states.get_mut(&owner) else {
            return false;
        };
        *peer = state::step(*peer, PeerEvent::HandshakeOk { now });
        true
    }
}
