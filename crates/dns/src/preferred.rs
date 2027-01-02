// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl DnsRouter {
    /// Tags of DNS servers whose PreferredDomain(domain) is
    /// true (adapter.DNSTransportWithPreferredDomain: mdns
    /// local zones, local neighbor_domain suffixes, hosts
    /// predefined names, live Tailscale DNS zones), for the route `preferred_by`
    /// condition (route/rule/rule_item_preferred_by_dns.go).
    pub fn dns_preferred_by(&self, domain: &str) -> Vec<String> {
        self.preferred_with(domain, |tag, name, search| {
            self.ctx().tailscale_preferred(tag, name, search)
        })
    }

    fn preferred_with(
        &self,
        domain: &str,
        consult: impl Fn(&str, &str, bool) -> bool,
    ) -> Vec<String> {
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
                        .any(|file| !self.dns_state.hosts_lookup(file, &canonical).is_empty())
                }
                DnsServerKind::Endpoint {
                    type_name,
                    endpoint: Some(tag),
                    accept_search_domain,
                    ..
                } if type_name == "tailscale" => consult(tag, &canonical, *accept_search_domain),
                _ => false,
            };
            if preferred {
                tags.push(server.tag.clone());
            }
        }
        tags
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_preferred_tags_use_the_dns_server_and_preserve_other_transports() {
        let opts = option::parse(
            r#"{
            "endpoints":[{"type":"tailscale","tag":"ts","state_directory":"test-ts"}],
            "dns":{"servers":[
                {"type":"tailscale","tag":"split","endpoint":"ts","accept_search_domain":true},
                {"type":"tailscale","tag":"exact","endpoint":"ts","accept_search_domain":false},
                {"type":"hosts","tag":"file","predefined":{"a.test":"192.0.2.1"}},
                {"type":"local","tag":"sys","neighbor_domain":[".home.test"]},
                {"type":"mdns","tag":"multicast"}
            ]}
        }"#,
        )
        .unwrap();
        let router = DnsRouter::new(Arc::new(opts), vec![], vec![], vec![]);
        let tags = |query: &str| {
            router.preferred_with(query, |tag, name, search| {
                assert_eq!(tag, "ts");
                name == "a.test" || (search && name == "short")
            })
        };
        assert_eq!(tags("A.TEST."), ["split", "exact", "file"]);
        assert_eq!(tags("short"), ["split"]);
        assert_eq!(tags("a.home.test"), ["sys"]);
        assert_eq!(tags("a.local"), ["sys", "multicast"]);
        assert!(tags("outside.test").is_empty());
        assert_eq!(router.preferred_with("a.test", |_, _, _| false), ["file"]);
    }
}
