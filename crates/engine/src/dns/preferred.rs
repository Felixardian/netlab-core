// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Tags of DNS servers whose PreferredDomain(domain) is
    /// true (adapter.DNSTransportWithPreferredDomain: mdns
    /// local zones, local neighbor_domain suffixes, hosts
    /// predefined names), for the route `preferred_by`
    /// condition (route/rule/rule_item_preferred_by_dns.go).
    pub fn dns_preferred_by(&self, domain: &str) -> Vec<String> {
        let canonical = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut tags = Vec::new();
        for server in &self.options.dns.servers {
            let preferred = match &server.kind {
                DnsServerKind::Mdns { .. } => mdns_is_local_domain(&canonical),
                // local PreferredDomain (local_preferred.go):
                // system hosts hit, neighbor suffix, or an
                // mDNS local zone.
                DnsServerKind::Local {
                    neighbor_domain, ..
                } => {
                    mdns_is_local_domain(&canonical)
                        || !self
                            .dns
                            .dns_state
                            .hosts_lookup(&default_hosts_path(), &canonical)
                            .is_empty()
                        || neighbor_domain.iter().any(|suffix| {
                            let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
                            canonical.ends_with(&suffix)
                                && (suffix.starts_with('.')
                                    || canonical.len() == suffix.len()
                                    || canonical[..canonical.len() - suffix.len()].ends_with('.'))
                        })
                }
                // hosts PreferredDomain (hosts.go): predefined
                // (addresses or alias) or a hosts-file hit.
                DnsServerKind::Hosts { path, predefined } => {
                    predefined.iter().any(|(name, _)| {
                        name.trim_end_matches('.').eq_ignore_ascii_case(&canonical)
                    }) || hosts_paths(path)
                        .iter()
                        .any(|file| !self.dns.dns_state.hosts_lookup(file, &canonical).is_empty())
                }
                _ => false,
            };
            if preferred {
                tags.push(server.tag.clone());
            }
        }
        tags
    }
}
