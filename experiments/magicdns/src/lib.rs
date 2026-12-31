//! Pure MagicDNS table construction and lookup logic.
//!
//! The crate deliberately has no network, device-registration, or platform
//! dependencies. It consumes synthetic peer metadata and returns an in-memory
//! DNS record table.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Metadata for one peer in a netmap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerInfo {
    /// The short peer name used to construct the MagicDNS name.
    pub name: String,
    /// The peer's already-known DNS name, retained as input metadata.
    pub dns_name: String,
    /// Optional IPv4 address for this peer.
    pub ipv4: Option<Ipv4Addr>,
    /// Optional IPv6 address for this peer.
    pub ipv6: Option<Ipv6Addr>,
    /// Whether the peer is currently online. Record construction does not use
    /// this value because offline peers remain in the official-style table.
    pub online: bool,
    /// Tags associated with the peer.
    pub tags: Vec<String>,
}

/// Configuration used to construct a MagicDNS table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MagicDnsConfig {
    /// The tailnet suffix appended to each peer name.
    pub tailnet_suffix: String,
    /// Whether MagicDNS records should be accepted and returned.
    pub accept_dns: bool,
    /// Search domains used when resolving a short query name.
    pub search_domains: Vec<String>,
    /// Additional records. These replace a peer record with the same name.
    pub extra_records: Vec<(String, Vec<IpAddr>)>,
}

/// An in-memory MagicDNS record table.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MagicDnsTable {
    /// DNS names mapped to all addresses assigned to that name.
    pub records: HashMap<String, Vec<IpAddr>>,
    /// Search domains used by [`lookup`].
    pub search_domains: Vec<String>,
}

/// Build a MagicDNS table from peer metadata and configuration.
///
/// Each peer gets a record named `<name>.<tailnet_suffix>`, with IPv4 before
/// IPv6 when both are present. A later peer with the same normalized name
/// replaces the earlier peer record. Extra records are applied last and
/// therefore replace any peer record with the same normalized name.
///
/// If `config.accept_dns` is false, the returned table has no records or
/// search domains.
pub fn build_table(peers: &[PeerInfo], config: &MagicDnsConfig) -> MagicDnsTable {
    if !config.accept_dns {
        return MagicDnsTable::default();
    }

    let mut records = HashMap::with_capacity(peers.len() + config.extra_records.len());

    for peer in peers {
        if normalize_name(&peer.name).is_empty() {
            continue;
        }
        let mut addresses = Vec::with_capacity(2);
        if let Some(ipv4) = peer.ipv4 {
            addresses.push(IpAddr::V4(ipv4));
        }
        if let Some(ipv6) = peer.ipv6 {
            addresses.push(IpAddr::V6(ipv6));
        }
        if addresses.is_empty() {
            continue;
        }
        let record_name = join_dns_name(&peer.name, &config.tailnet_suffix);
        records.insert(record_name, addresses);
    }

    for (name, addresses) in &config.extra_records {
        let record_name = normalize_name(name);
        if record_name.is_empty() {
            continue;
        }
        records.insert(record_name, addresses.clone());
    }

    MagicDnsTable {
        records,
        search_domains: config.search_domains.clone(),
    }
}

/// Look up a DNS name in a MagicDNS table.
///
/// Matching ignores ASCII case and any trailing dots. A query containing no
/// dot is first tried as written, then with each configured search domain
/// appended in order. An empty result is still a successful lookup and is
/// returned as `Some(Vec::new())`.
pub fn lookup(table: &MagicDnsTable, query_name: &str) -> Option<Vec<IpAddr>> {
    let normalized_query = normalize_name(query_name);
    if normalized_query.is_empty() {
        return None;
    }

    if let Some(addresses) = table.records.get(&normalized_query) {
        return Some(addresses.clone());
    }

    if !normalized_query.contains('.') {
        for domain in &table.search_domains {
            let candidate = join_dns_name(&normalized_query, &normalize_name(domain));
            if let Some(addresses) = table.records.get(&candidate) {
                return Some(addresses.clone());
            }
        }
    }

    None
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn join_dns_name(left: &str, right: &str) -> String {
    let left = normalize_name(left);
    let right = normalize_name(right);
    match (left.is_empty(), right.is_empty()) {
        (true, true) => String::new(),
        (true, false) => right,
        (false, true) => left,
        (false, false) => format!("{left}.{right}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(name: &str, ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>, online: bool) -> PeerInfo {
        PeerInfo {
            name: name.to_owned(),
            dns_name: format!("{name}.input.example"),
            ipv4,
            ipv6,
            online,
            tags: vec!["tag:synthetic".to_owned()],
        }
    }

    fn config() -> MagicDnsConfig {
        MagicDnsConfig {
            tailnet_suffix: "tail.example".to_owned(),
            accept_dns: true,
            search_domains: vec!["tail.example".to_owned()],
            extra_records: Vec::new(),
        }
    }

    #[test]
    fn builds_ipv4_and_ipv6_records_for_each_peer() {
        let peers = vec![peer(
            "alpha",
            Some(Ipv4Addr::new(100, 64, 0, 1)),
            Some(Ipv6Addr::LOCALHOST),
            true,
        )];

        let table = build_table(&peers, &config());

        assert_eq!(
            table.records.get("alpha.tail.example"),
            Some(&vec![
                IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ])
        );
    }

    #[test]
    fn rejects_dns_with_an_empty_table() {
        let mut cfg = config();
        cfg.accept_dns = false;

        let table = build_table(
            &[peer("alpha", Some(Ipv4Addr::LOCALHOST), None, true)],
            &cfg,
        );

        assert!(table.records.is_empty());
        assert!(table.search_domains.is_empty());
    }

    #[test]
    fn extra_record_replaces_a_peer_record() {
        let mut cfg = config();
        cfg.extra_records = vec![(
            "ALPHA.TAIL.EXAMPLE.".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99))],
        )];

        let table = build_table(
            &[peer(
                "alpha",
                Some(Ipv4Addr::new(100, 64, 0, 1)),
                None,
                true,
            )],
            &cfg,
        );

        assert_eq!(
            lookup(&table, "alpha.tail.example"),
            Some(vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99))])
        );
    }

    #[test]
    fn lookup_is_case_insensitive_and_accepts_a_trailing_dot() {
        let table = build_table(
            &[peer("alpha", Some(Ipv4Addr::LOCALHOST), None, true)],
            &config(),
        );

        assert_eq!(
            lookup(&table, "ALPHA.TAIL.EXAMPLE."),
            Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        );
    }

    #[test]
    fn lookup_expands_a_short_name_with_search_domains() {
        let table = build_table(
            &[peer("alpha", Some(Ipv4Addr::LOCALHOST), None, true)],
            &config(),
        );

        assert_eq!(
            lookup(&table, "Alpha"),
            Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        );
    }

    #[test]
    fn offline_peers_are_retained() {
        let table = build_table(
            &[peer(
                "offline",
                Some(Ipv4Addr::new(100, 64, 0, 2)),
                None,
                false,
            )],
            &config(),
        );

        assert!(table.records.contains_key("offline.tail.example"));
    }

    #[test]
    fn later_duplicate_peer_replaces_the_earlier_peer() {
        let peers = vec![
            peer("same", Some(Ipv4Addr::new(100, 64, 0, 1)), None, true),
            peer("SAME", Some(Ipv4Addr::new(100, 64, 0, 2)), None, true),
        ];

        let table = build_table(&peers, &config());

        assert_eq!(
            lookup(&table, "same.tail.example"),
            Some(vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))])
        );
    }

    #[test]
    fn empty_peer_list_preserves_configured_search_domains() {
        let table = build_table(&[], &config());

        assert!(table.records.is_empty());
        assert_eq!(table.search_domains, vec!["tail.example"]);
    }

    #[test]
    fn peer_with_only_ipv6_gets_an_ipv6_record() {
        let table = build_table(
            &[peer("v6", None, Some(Ipv6Addr::LOCALHOST), true)],
            &config(),
        );

        assert_eq!(
            lookup(&table, "v6.tail.example"),
            Some(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)])
        );
    }

    #[test]
    fn peers_without_name_or_addresses_are_skipped() {
        let peers = vec![
            peer("", Some(Ipv4Addr::LOCALHOST), None, true),
            peer("noaddr", None, None, true),
        ];
        let mut cfg = config();
        cfg.extra_records = vec![("".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])];

        let table = build_table(&peers, &cfg);

        assert!(table.records.is_empty());
        assert_eq!(lookup(&table, "noaddr"), None);
    }

    #[test]
    fn empty_suffix_uses_bare_peer_name() {
        let mut cfg = config();
        cfg.tailnet_suffix = String::new();
        cfg.search_domains = Vec::new();

        let table = build_table(
            &[peer("alpha", Some(Ipv4Addr::LOCALHOST), None, true)],
            &cfg,
        );

        assert_eq!(
            lookup(&table, "alpha"),
            Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        );
    }

    #[test]
    fn lookup_returns_none_for_unknown_names_and_empty_queries() {
        let table = build_table(&[], &config());

        assert_eq!(lookup(&table, "missing"), None);
        assert_eq!(lookup(&table, "..."), None);
    }
}
