//! Join control-plane service information to an authenticated, routed node.
//! Never infer a principal from a subnet route, name, or client-supplied IP.
use super::map::Peer;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use ts_control_serde::{HostInfo, MapResponse, Node, Service, ServiceProto};
use ts_packetfilter_serde::{FilterRule, IpRange, SrcIp};

#[derive(Default)]
pub struct Advertisement {
    pub ssh_keys: Vec<String>,
    pub peer_api: Option<u16>,
}

impl Advertisement {
    pub(super) fn apply<'a>(&'a self, host: &mut HostInfo<'a>) {
        if !self.ssh_keys.is_empty() {
            host.ssh_host_keys = Some(self.ssh_keys.iter().map(String::as_str).collect());
        }
        if let Some(port) = self.peer_api {
            let services = host.services.get_or_insert_default();
            for proto in [ServiceProto::PeerApi4, ServiceProto::PeerApi6] {
                services.push(Service {
                    proto,
                    port,
                    description: "",
                });
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct ServicePeer {
    pub user: i64,
    pub login: String,
    pub display_name: String,
    pub profile_pic_url: String,
    pub sharee_node: bool,
    pub expired: bool,
    pub last_seen: i64,
    pub os: String,
    pub keys: Vec<String>,
    pub api: Vec<SocketAddr>,
    pub file_sharing: bool,
    pub ssh: bool,
    pub tagged: bool,
    pub valid: bool,
    pub send_to: bool,
    pub receive_from: bool,
    pub relay: bool,
}

struct Record {
    id: String,
    key: [u8; 32],
    ips: [IpAddr; 2],
    info: ServicePeer,
}

impl From<&Node<'_>> for Record {
    fn from(n: &Node<'_>) -> Self {
        let ips = [
            IpAddr::V4(n.addresses.0.addr()),
            IpAddr::V6(n.addresses.1.addr()),
        ];
        let mut ports = [None; 2];
        for service in n
            .host_info
            .services
            .iter()
            .flatten()
            .filter(|s| s.port != 0)
        {
            match service.proto {
                ServiceProto::PeerApi4 => ports[0] = Some(service.port),
                ServiceProto::PeerApi6 => ports[1] = Some(service.port),
                _ => {}
            }
        }
        Self {
            id: n.stable_id.0.into(),
            key: n.key.to_x25519_dalek().to_bytes(),
            ips,
            info: ServicePeer {
                user: n.user,
                sharee_node: n.host_info.sharee_node,
                expired: n.expired,
                last_seen: n.last_seen.map_or(0, |t| t.as_second()),
                os: n.host_info.os.into(),
                keys: n
                    .host_info
                    .ssh_host_keys
                    .iter()
                    .flatten()
                    .map(|s| (*s).to_owned())
                    .collect(),
                api: ips
                    .into_iter()
                    .zip(ports)
                    .filter_map(|(ip, p)| Some(SocketAddr::new(ip, p?)))
                    .collect(),
                tagged: n.tags.as_ref().is_some_and(|t| !t.is_empty()),
                valid: !n.unsigned_peer_api_only
                    && !n.expired
                    && n.id > 0
                    && !n.stable_id.0.is_empty(),
                ..Default::default()
            },
        }
    }
}

enum Source {
    Ip(IpRange),
    Capability(String),
}
struct Grant {
    src: Vec<Source>,
    dst: Vec<ipnet::IpNet>,
    send: bool,
    target: bool,
    relay: bool,
}

fn grants(rules: &[FilterRule<'_>]) -> Vec<Grant> {
    let mut grants = Vec::new();
    for rule in rules.iter().filter_map(FilterRule::as_app) {
        for grant in &rule.cap_grant {
            let has = |name: &str| grant.peer_caps.keys().any(|k| k.0 == name);
            let target = has("https://tailscale.com/cap/file-sharing-target");
            let send = has("https://tailscale.com/cap/file-send");
            let relay = has("tailscale.com/cap/relay");
            if send || target || relay {
                let src = rule
                    .src_ips
                    .iter()
                    .map(|s| match s {
                        SrcIp::IpRange(ip) => Source::Ip(ip.clone()),
                        SrcIp::NodeCap(c) => Source::Capability((*c).into()),
                    })
                    .collect();
                grants.push(Grant {
                    src,
                    dst: grant.dsts.clone(),
                    send,
                    target,
                    relay,
                });
            }
        }
    }
    grants
}

#[derive(Default)]
pub(super) struct ServiceMap {
    records: BTreeMap<i64, Record>,
    profiles: BTreeMap<i64, (String, String, String)>,
    pub(super) domains: Vec<String>,
    filters: BTreeMap<String, Vec<Grant>>,
    pub(super) ssh_policy: Option<Arc<serde_json::Value>>,
    me: Option<i64>,
}
impl ServiceMap {
    pub(super) fn update(&mut self, frame: &MapResponse<'_>, first: bool) {
        if first {
            *self = Self::default();
        }
        if let Some(dns) = &frame.dns_config {
            self.domains = dns
                .cert_domains
                .iter()
                .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
                .collect();
        }
        if let Some(policy) = frame.ssh_policy {
            self.ssh_policy = serde_json::from_str(policy.get()).ok().map(Arc::new);
        }
        if let Some(node) = &frame.node {
            if let Some(id) = self.me.replace(node.id) {
                self.records.remove(&id);
            }
            self.records.insert(node.id, node.into());
        }
        if frame.peers.is_some() {
            self.records.retain(|id, _| Some(*id) == self.me);
        }
        for id in frame.peers_removed.iter().flatten() {
            self.records.remove(id);
        }
        for n in frame
            .peers
            .iter()
            .flatten()
            .chain(frame.peers_changed.iter().flatten())
        {
            self.records.insert(n.id, n.into());
        }
        for change in frame.peers_changed_patch.iter().flatten() {
            if let (Some(t), Some(r)) = (change.last_seen, self.records.get_mut(&change.node_id)) {
                r.info.last_seen = t.as_second();
            }
            if let (Some(key), Some(r)) = (change.key, self.records.get_mut(&change.node_id)) {
                r.key = key.to_x25519_dalek().to_bytes();
            }
        }
        for (id, seen) in &frame.peer_seen_change {
            if let Some(r) = self.records.get_mut(id) {
                r.info.last_seen = if *seen {
                    jiff::Timestamp::now().as_second()
                } else {
                    0
                };
            }
        }
        for p in &frame.user_profiles {
            self.profiles.insert(
                p.id,
                (
                    p.login_name.into(),
                    p.display_name.unwrap_or_default().into(),
                    p.profile_pic_url
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                ),
            );
        }
        if let Some(rules) = &frame.packet_filter {
            self.filters.insert("base".into(), grants(rules));
        }
        if matches!(frame.packet_filters.get("*"), Some(None)) {
            self.filters.clear();
        }
        for (k, v) in &frame.packet_filters {
            if let Some(rules) = v {
                self.filters.insert((*k).into(), grants(rules));
            } else {
                self.filters.remove(*k);
            }
        }
    }
    pub(super) fn permits_exit(&self, peer: &Peer) -> bool {
        self.records.get(&peer.number).is_some_and(|r| {
            r.id == peer.id && r.key == peer.key && r.ips == peer.ips && r.info.valid
        })
    }
    pub(super) fn attach(&self, peer: &mut Peer, local: Option<&Peer>) {
        let Some(r) = self.records.get(&peer.number) else {
            return;
        };
        if r.id != peer.id
            || r.key != peer.key
            || r.ips != peer.ips
            || local.is_none() != (self.me == Some(peer.number))
        {
            return;
        }
        let mut info = r.info.clone();
        if let Some(login) = self
            .profiles
            .get(&info.user)
            .filter(|_| info.user > 0 && !info.tagged)
        {
            (info.login, info.display_name, info.profile_pic_url) = login.clone();
        }
        if peer.expiry.is_some_and(|t| t <= jiff::Timestamp::now()) || info.expired {
            info.valid = false;
            info.api.clear();
            info.keys.clear();
            peer.services = info;
            return;
        }
        info.file_sharing = peer
            .caps
            .contains_key("https://tailscale.com/cap/file-sharing");
        info.ssh = peer.caps.contains_key("https://tailscale.com/cap/ssh");
        if let Some(me) = local {
            let same = info.user > 0
                && info.user == me.services.user
                && !me.services.tagged
                && !info.tagged;
            let mut send = same;
            let mut recv = same;
            for g in self.filters.values().flatten() {
                if g.dst
                    .iter()
                    .any(|dst| me.ips.iter().any(|ip| dst.contains(ip)))
                    && g.src.iter().any(|s| match s {
                        Source::Ip(range) => peer.ips.iter().any(|ip| range.contains(ip)),
                        Source::Capability(cap) => peer.caps.contains_key(cap),
                    })
                {
                    send |= g.target;
                    recv |= g.send;
                    info.relay |= g.relay && me.services.valid && info.valid;
                }
            }
            let enabled = me.services.valid && info.valid && me.services.file_sharing;
            info.send_to = enabled && send && info.os != "tvOS" && !info.api.is_empty();
            info.receive_from = enabled && recv;
        }
        peer.services = info;
    }
}
