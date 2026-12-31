//! Pure subnet-router route selection and lookup logic.
//!
//! This module has no network, device-registration, or platform dependencies.
//! It operates only on caller-provided peer announcements and local
//! configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An IPv4 or IPv6 network prefix.
///
/// `prefix_len` is allowed to be out of range so callers can pass untrusted
/// configuration to [`build_routes`] for validation. Use [`IpNet::is_valid`]
/// before treating a value as a network prefix.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IpNet {
    /// An address belonging to the prefix. Host bits are cleared when the
    /// prefix is canonicalized for route construction and matching.
    pub addr: IpAddr,
    /// Prefix length in bits. Valid ranges are 0..=32 for IPv4 and 0..=128
    /// for IPv6.
    pub prefix_len: u8,
}

impl IpNet {
    /// Construct a prefix value without rejecting an invalid prefix length.
    ///
    /// Keeping construction infallible lets [`build_routes`] report malformed
    /// `advertise_routes` entries in its conflict list.
    pub const fn new(addr: IpAddr, prefix_len: u8) -> Self {
        Self { addr, prefix_len }
    }

    /// Return whether this prefix length is valid for its address family.
    pub const fn is_valid(self) -> bool {
        match self.addr {
            IpAddr::V4(_) => self.prefix_len <= 32,
            IpAddr::V6(_) => self.prefix_len <= 128,
        }
    }

    /// Return the canonical network prefix, or `None` for an invalid prefix.
    pub fn canonical(self) -> Option<Self> {
        if !self.is_valid() {
            return None;
        }

        Some(Self {
            addr: masked_addr(self.addr, self.prefix_len),
            prefix_len: self.prefix_len,
        })
    }

    /// Return whether this prefix contains the supplied IP address.
    pub fn contains(self, ip: IpAddr) -> bool {
        let Some(canonical) = self.canonical() else {
            return false;
        };
        same_family(canonical.addr, ip) && masked_addr(ip, canonical.prefix_len) == canonical.addr
    }

    /// Return whether this prefix overlaps another prefix in the same family.
    pub fn overlaps(self, other: Self) -> bool {
        let (Some(left), Some(right)) = (self.canonical(), other.canonical()) else {
            return false;
        };
        same_family(left.addr, right.addr)
            && (left.contains(right.addr) || right.contains(left.addr))
    }
}

/// Peer subnet announcements supplied to route construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerRoutes {
    /// Stable peer identifier used for primary selection and route output.
    pub peer_id: String,
    /// Prefixes announced by the peer.
    pub advertised: Vec<IpNet>,
    /// Whether this peer is currently online.
    pub online: bool,
    /// Whether this peer is an exit node. Exit-node status is retained as
    /// input metadata and does not alter subnet route selection in this batch.
    pub is_exit_node: bool,
}

/// Local subnet-router configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubnetConfig {
    /// Whether peer-announced routes may be installed in the result.
    pub accept_routes: bool,
    /// Prefixes configured for local advertisement. They are validated only
    /// and are never inserted into the returned route list.
    pub advertise_routes: Vec<IpNet>,
    /// Locally owned prefixes that must not be routed through a peer.
    pub local_subnets: Vec<IpNet>,
}

/// One selected route entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteEntry {
    /// Canonical network prefix.
    pub prefix: IpNet,
    /// Peer selected to serve this prefix.
    pub peer_id: String,
    /// Whether this entry is the selected primary route.
    pub primary: bool,
}

/// A prefix that could not be represented as an unambiguous peer route.
///
/// For a peer conflict or local-subnet overlap, `peer_ids` lists the affected
/// peers. For an invalid `SubnetConfig::advertise_routes` entry, the list is
/// empty because no peer announced that malformed prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteConflict {
    /// The original prefix for validation failures, or canonical prefix for
    /// peer and local-subnet conflicts.
    pub prefix: IpNet,
    /// Peers involved in the conflict. Empty means an invalid local
    /// `advertise_routes` prefix.
    pub peer_ids: Vec<String>,
}

/// The selected route table and all reported conflicts.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RouteTable {
    /// Peer routes selected by [`build_routes`].
    pub routes: Vec<RouteEntry>,
    /// Duplicate, locally overlapping, or invalid-advertisement reports.
    pub conflicts: Vec<RouteConflict>,
}

#[derive(Clone, Debug)]
struct Candidate {
    peer_id: String,
    online: bool,
}

/// Build a route table from peer announcements and local configuration.
///
/// For each canonical prefix, an online peer sorts before an offline peer, and
/// ties are resolved by ascending `peer_id`. Only the selected peer is placed
/// in `routes`; a prefix with multiple peers also produces one conflict listing
/// all of its peer IDs. Prefixes overlapping `local_subnets` produce conflicts
/// and are excluded from routes. Invalid `advertise_routes` entries produce
/// empty-peer conflicts and never enter routes.
pub fn build_routes(peers: &[PeerRoutes], config: &SubnetConfig) -> RouteTable {
    let mut conflicts = Vec::new();

    for &prefix in &config.advertise_routes {
        if !prefix.is_valid() {
            conflicts.push(RouteConflict {
                prefix,
                peer_ids: Vec::new(),
            });
        }
    }

    let local_subnets: Vec<IpNet> = config
        .local_subnets
        .iter()
        .filter_map(|prefix| prefix.canonical())
        .collect();

    let mut grouped: BTreeMap<IpNet, Vec<Candidate>> = BTreeMap::new();
    let mut local_conflicts: BTreeMap<IpNet, BTreeSet<String>> = BTreeMap::new();

    for peer in peers {
        for &advertised in &peer.advertised {
            let Some(prefix) = advertised.canonical() else {
                local_conflicts
                    .entry(advertised)
                    .or_default()
                    .insert(peer.peer_id.clone());
                continue;
            };

            if local_subnets.iter().any(|local| prefix.overlaps(*local)) {
                local_conflicts
                    .entry(prefix)
                    .or_default()
                    .insert(peer.peer_id.clone());
                continue;
            }

            grouped.entry(prefix).or_default().push(Candidate {
                peer_id: peer.peer_id.clone(),
                online: peer.online,
            });
        }
    }

    for (prefix, peer_ids) in local_conflicts {
        conflicts.push(RouteConflict {
            prefix,
            peer_ids: peer_ids.into_iter().collect(),
        });
    }

    let mut routes = Vec::new();
    for (prefix, mut candidates) in grouped {
        // A repeated announcement from one peer is still one announcer, even
        // when it arrives in separate PeerRoutes entries. Group by peer_id
        // first so duplicates are adjacent; if the duplicate metadata
        // disagrees on online state, the online copy wins.
        candidates.sort_by(|left, right| {
            left.peer_id
                .cmp(&right.peer_id)
                .then_with(|| right.online.cmp(&left.online))
        });
        candidates.dedup_by(|left, right| left.peer_id == right.peer_id);
        candidates.sort_by(|left, right| {
            right
                .online
                .cmp(&left.online)
                .then_with(|| left.peer_id.cmp(&right.peer_id))
        });

        if candidates.len() > 1 {
            conflicts.push(RouteConflict {
                prefix,
                peer_ids: candidates
                    .iter()
                    .map(|candidate| candidate.peer_id.clone())
                    .collect(),
            });
        }

        if config.accept_routes {
            let primary = &candidates[0];
            routes.push(RouteEntry {
                prefix,
                peer_id: primary.peer_id.clone(),
                primary: true,
            });
        }
    }

    RouteTable { routes, conflicts }
}

/// Find the route with the longest matching prefix for an IP address.
///
/// If callers provide multiple same-length matching entries, a `primary`
/// entry wins. The table produced by [`build_routes`] has at most one entry per
/// prefix.
pub fn lookup_route(table: &RouteTable, ip: IpAddr) -> Option<&RouteEntry> {
    table
        .routes
        .iter()
        .filter(|entry| entry.prefix.contains(ip))
        .max_by(|left, right| {
            left.prefix
                .prefix_len
                .cmp(&right.prefix.prefix_len)
                .then_with(|| left.primary.cmp(&right.primary))
        })
}

fn same_family(left: IpAddr, right: IpAddr) -> bool {
    matches!(
        (left, right),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

fn masked_addr(addr: IpAddr, prefix_len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(addr) => {
            IpAddr::V4(Ipv4Addr::from(
                mask_bits(u32::from(addr) as u128, prefix_len, 32) as u32,
            ))
        }
        IpAddr::V6(addr) => {
            IpAddr::V6(Ipv6Addr::from(mask_bits(u128::from(addr), prefix_len, 128)))
        }
    }
}

fn mask_bits(value: u128, prefix_len: u8, width: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= width {
        value
    } else {
        value & (u128::MAX << (width - prefix_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(octets: [u8; 4], prefix_len: u8) -> IpNet {
        IpNet::new(IpAddr::V4(Ipv4Addr::from(octets)), prefix_len)
    }

    fn v6(segments: [u16; 8], prefix_len: u8) -> IpNet {
        IpNet::new(IpAddr::V6(Ipv6Addr::from(segments)), prefix_len)
    }

    fn peer(peer_id: &str, advertised: Vec<IpNet>, online: bool) -> PeerRoutes {
        PeerRoutes {
            peer_id: peer_id.to_owned(),
            advertised,
            online,
            is_exit_node: false,
        }
    }

    fn config() -> SubnetConfig {
        SubnetConfig {
            accept_routes: true,
            advertise_routes: Vec::new(),
            local_subnets: Vec::new(),
        }
    }

    #[test]
    fn accept_routes_false_keeps_conflicts_but_no_routes() {
        let mut cfg = config();
        cfg.accept_routes = false;
        let table = build_routes(
            &[
                peer("peer-a", vec![v4([10, 20, 0, 0], 16)], true),
                peer("peer-b", vec![v4([10, 20, 0, 0], 16)], true),
            ],
            &cfg,
        );

        assert!(table.routes.is_empty());
        assert_eq!(table.conflicts.len(), 1);
        assert_eq!(table.conflicts[0].peer_ids, vec!["peer-a", "peer-b"]);
    }

    #[test]
    fn online_peer_is_primary_and_other_peer_is_reported() {
        let table = build_routes(
            &[
                peer("offline", vec![v4([10, 20, 0, 0], 16)], false),
                peer("online", vec![v4([10, 20, 0, 0], 16)], true),
            ],
            &config(),
        );

        assert_eq!(
            table.routes,
            vec![RouteEntry {
                prefix: v4([10, 20, 0, 0], 16),
                peer_id: "online".to_owned(),
                primary: true,
            }]
        );
        assert_eq!(table.conflicts[0].peer_ids, vec!["online", "offline"]);
    }

    #[test]
    fn peer_id_breaks_primary_ties_and_offline_routes_are_retained() {
        let table = build_routes(
            &[
                peer("zeta", vec![v4([10, 30, 0, 0], 16)], false),
                peer("alpha", vec![v4([10, 30, 0, 0], 16)], false),
            ],
            &config(),
        );

        assert_eq!(table.routes[0].peer_id, "alpha");
        assert!(table.routes[0].primary);
    }

    #[test]
    fn local_overlap_is_excluded_and_reported() {
        let mut cfg = config();
        cfg.local_subnets = vec![v4([10, 0, 0, 0], 8)];
        let table = build_routes(&[peer("peer-a", vec![v4([10, 20, 0, 0], 16)], true)], &cfg);

        assert!(table.routes.is_empty());
        assert_eq!(table.conflicts[0].prefix, v4([10, 20, 0, 0], 16));
        assert_eq!(table.conflicts[0].peer_ids, vec!["peer-a"]);
    }

    #[test]
    fn lookup_uses_longest_prefix_and_primary_for_equal_lengths() {
        let table = RouteTable {
            routes: vec![
                RouteEntry {
                    prefix: v4([10, 0, 0, 0], 8),
                    peer_id: "broad".to_owned(),
                    primary: true,
                },
                RouteEntry {
                    prefix: v4([10, 20, 0, 0], 16),
                    peer_id: "specific-secondary".to_owned(),
                    primary: false,
                },
                RouteEntry {
                    prefix: v4([10, 20, 0, 0], 16),
                    peer_id: "specific-primary".to_owned(),
                    primary: true,
                },
            ],
            conflicts: Vec::new(),
        };

        assert_eq!(
            lookup_route(&table, IpAddr::V4(Ipv4Addr::new(10, 20, 1, 7)))
                .map(|entry| entry.peer_id.as_str()),
            Some("specific-primary")
        );
        assert_eq!(
            lookup_route(&table, IpAddr::V4(Ipv4Addr::new(10, 99, 1, 7)))
                .map(|entry| entry.peer_id.as_str()),
            Some("broad")
        );
    }

    #[test]
    fn advertise_routes_are_only_validated_and_invalid_prefixes_are_reported() {
        let mut cfg = config();
        cfg.advertise_routes = vec![v4([192, 0, 2, 0], 33), v6([0; 8], 129)];
        let table = build_routes(&[], &cfg);

        assert!(table.routes.is_empty());
        assert_eq!(table.conflicts.len(), 2);
        assert!(
            table
                .conflicts
                .iter()
                .all(|conflict| conflict.peer_ids.is_empty())
        );
    }

    #[test]
    fn empty_lists_produce_an_empty_table() {
        let table = build_routes(&[], &config());

        assert_eq!(table, RouteTable::default());
    }

    #[test]
    fn ipv6_subnet_is_retained_and_found() {
        let prefix = v6([0x2001, 0xdb8, 0x1234, 0, 0, 0, 0, 0], 48);
        let table = build_routes(&[peer("v6-peer", vec![prefix], false)], &config());

        assert_eq!(table.routes[0].prefix, prefix);
        assert_eq!(
            lookup_route(
                &table,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 1, 2, 3, 4, 5))
            )
            .map(|entry| entry.peer_id.as_str()),
            Some("v6-peer")
        );
    }

    #[test]
    fn prefix_containment_handles_host_bits_and_family_boundaries() {
        let broad = v4([10, 0, 0, 99], 8);
        let narrow = v4([10, 20, 30, 99], 24);

        assert!(broad.overlaps(narrow));
        assert!(broad.contains(IpAddr::V4(Ipv4Addr::new(10, 250, 1, 1))));
        assert!(!broad.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(broad.canonical(), Some(v4([10, 0, 0, 0], 8)));
    }

    #[test]
    fn repeated_announcement_from_one_peer_does_not_create_a_peer_conflict() {
        let prefix = v4([10, 40, 0, 0], 16);
        let table = build_routes(&[peer("peer-a", vec![prefix, prefix], true)], &config());

        assert_eq!(table.routes.len(), 1);
        assert!(table.conflicts.is_empty());
    }

    #[test]
    fn duplicate_peer_entries_with_mixed_online_state_dedup_to_one() {
        let prefix = v4([10, 50, 0, 0], 16);
        let table = build_routes(
            &[
                peer("peer-a", vec![prefix], true),
                peer("peer-b", vec![prefix], true),
                peer("peer-a", vec![prefix], false),
            ],
            &config(),
        );

        assert_eq!(table.routes.len(), 1);
        assert_eq!(table.routes[0].peer_id, "peer-a");
        assert_eq!(table.conflicts.len(), 1);
        assert_eq!(table.conflicts[0].peer_ids, vec!["peer-a", "peer-b"]);
    }

    #[test]
    fn invalid_peer_prefix_is_reported_not_routed() {
        let table = build_routes(
            &[peer("peer-a", vec![v4([10, 60, 0, 0], 33)], true)],
            &config(),
        );

        assert!(table.routes.is_empty());
        assert_eq!(table.conflicts.len(), 1);
        assert_eq!(table.conflicts[0].peer_ids, vec!["peer-a"]);
    }

    #[test]
    fn prefix_length_boundaries_and_cross_family_lookup() {
        let table = build_routes(
            &[
                peer("v4-default", vec![v4([0, 0, 0, 0], 0)], true),
                peer("v4-host", vec![v4([192, 0, 2, 7], 32)], true),
                peer(
                    "v6-host",
                    vec![v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 128)],
                    true,
                ),
            ],
            &config(),
        );

        assert_eq!(table.routes.len(), 3);
        assert_eq!(
            lookup_route(&table, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
                .map(|entry| entry.peer_id.as_str()),
            Some("v4-host")
        );
        assert_eq!(
            lookup_route(&table, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
                .map(|entry| entry.peer_id.as_str()),
            Some("v4-default")
        );
        // A v6 query never matches v4 routes and vice versa.
        assert_eq!(lookup_route(&table, IpAddr::V6(Ipv6Addr::LOCALHOST)), None);
    }
}
