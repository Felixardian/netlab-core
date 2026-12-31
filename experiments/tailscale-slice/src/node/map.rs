//! Publish one immutable set of decisions per committed peer view.
use super::LocalPolicy;
use netlab_acl::{self as acl, AclDecision, AclQuery};
use netlab_endpoint_config::{ExitMode, NormalizedConfig};
use netlab_exit_node::{self as exit, ExitCandidate, ExitConfig, ExitDecision};
use netlab_magicdns::{self as dns, MagicDnsConfig, MagicDnsTable, PeerInfo};
use netlab_peer_state::{self as state, PeerEvent, PeerState, Phase};
use netlab_subnet_router::{self as subnet, IpNet, PeerRoutes, RouteTable, SubnetConfig};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::RwLock,
    time::Instant,
};
use tokio::sync::Notify;
use ts_control::{Node, NodeStatus};
use ts_packetfilter::PacketInfo;
use ts_runtime::policy::{NodePolicy, Routes};
use ts_transport::PeerId;

#[derive(Clone)]
struct Local {
    ips: [IpAddr; 2],
    suffix: String,
    tags: Vec<String>,
    id: String,
}

#[derive(Default)]
struct Tables {
    local: Option<Local>,
    names: MagicDnsTable,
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
    expected: tailscale::keys::NodePublicKey,
    local: LocalPolicy,
    accept_dns: bool,
    accept_routes: bool,
    exit: ExitConfig,
    tables: RwLock<Tables>,
    initialized: Notify,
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
        Self {
            start: Instant::now(),
            expected,
            local,
            accept_routes: config.accept_routes,
            accept_dns: config.accept_dns,
            exit: ExitConfig {
                mode,
                allow_lan_access: config.exit_node_allow_lan_access,
            },
            tables: RwLock::default(),
            initialized: Notify::new(),
        }
    }

    pub(super) async fn ready(&self) {
        self.initialized.notified().await;
    }

    pub(super) fn resolve(&self, name: &str) -> Option<Vec<IpAddr>> {
        dns::lookup(&self.tables.read().ok()?.names, name)
    }

    pub(super) fn route(&self, ip: IpAddr) -> Option<String> {
        self.tables.read().ok()?.route(ip).map(str::to_owned)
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

    pub(super) fn inbound(&self, src: IpAddr, dst: IpAddr, port: u16) -> AclDecision {
        let Ok(view) = self.tables.read() else {
            return AclDecision::default();
        };
        let Some(local) = &view.local else {
            return AclDecision::default();
        };
        if !local.ips.contains(&dst) || src.is_ipv4() != dst.is_ipv4() {
            return AclDecision::default();
        }
        let Some(owner) = view.route(src) else {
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
            dst_tags: local.tags.clone(),
            dst_port: port,
        };
        let dst_groups = self
            .local
            .groups
            .get(&local.id)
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
            let online = matches!(p.status, NodeStatus::Online);
            let reachable = !matches!(p.status, NodeStatus::Offline(_));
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
            candidates.push(ExitCandidate {
                peer_id: id.clone(),
                name: p.hostname.clone(),
                online,
                offers_exit,
                latency_ms: None,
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
        let selected = exit::decide(&candidates, &self.exit, current);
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
        if selected.lan_access {
            next.blocks
                .extend(self.local.lan.iter().copied().map(prefix));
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
            reserved.extend(self.local.lan.iter().copied().map(prefix));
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
            return Routes::default();
        }
        let local = update
            .map(|n| Local {
                ips: addresses(n),
                suffix: n.tailnet.clone().unwrap_or_default(),
                tags: n.tags.clone(),
                id: n.stable_id.0.clone(),
            })
            .or_else(|| view.local.clone());
        let Some(local) = local else {
            return Routes::default();
        };
        let (next, routes) = self.build(&view, local, peers);
        *view = next;
        if view.exit.is_some() {
            self.initialized.notify_one();
        }
        routes
    }

    fn allow(&self, packet: &PacketInfo) -> bool {
        if !self.inbound(packet.src, packet.dst, packet.port).allowed {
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
            let Some(id) = view.route(packet.src) else {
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
