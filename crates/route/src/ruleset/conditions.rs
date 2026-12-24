//! Split from `ruleset.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

impl RouteManager {
    pub fn geo_conditions_match(&self, c: &Conditions, target: &Target, host: &str) -> bool {
        let db = self.geo_db.lock().unwrap();
        if !c.geoip.is_empty() {
            let dest = target
                .host
                .parse::<IpAddr>()
                .ok()
                .or_else(|| target.meta.response_ips.first().copied());
            let matched = dest
                .and_then(|ip| db.country(ip))
                .is_some_and(|code| c.geoip.iter().any(|want| want.eq_ignore_ascii_case(&code)));
            if !matched {
                return false;
            }
        }
        if !c.source_geoip.is_empty() {
            let matched = target
                .meta
                .source_ip
                .and_then(|ip| db.country(ip))
                .is_some_and(|code| {
                    c.source_geoip
                        .iter()
                        .any(|want| want.eq_ignore_ascii_case(&code))
                });
            if !matched {
                return false;
            }
        }
        c.geosite.is_empty() || c.geosite.iter().any(|code| db.geosite_match(code, host))
    }

    pub fn headless_matches(
        &self,
        rule: &HeadlessRule,
        target: &Target,
        match_source: bool,
    ) -> bool {
        match rule {
            HeadlessRule::Default(conditions) => {
                self.conditions_match(conditions, target, match_source)
            }
            HeadlessRule::Logical {
                mode,
                rules,
                invert,
            } => {
                let matched = if mode == "and" {
                    rules
                        .iter()
                        .all(|r| self.headless_matches(r, target, match_source))
                } else {
                    rules
                        .iter()
                        .any(|r| self.headless_matches(r, target, match_source))
                };
                matched ^ invert
            }
        }
    }

    /// All present conditions must match (route/rule/rule_default.go
    /// item list); `invert` negates the whole. Absent host metadata
    /// never matches a condition requiring it.
    /// Server addresses / search domains of a DNS transport
    /// for `dns_server_address` / `dns_search_domain`
    /// (adapter.DNSTransportWithConfiguration): only
    /// local/dhcp/resolved and endpoint-bound transports
    /// expose a configuration; other types (and unknown
    /// tags) never match — official Start errors on them.
    /// Local/DHCP/resolved read the host environment;
    /// endpoint transports read the negotiated resolvers
    /// when the engine has them, else the host values.
    pub(crate) fn dns_transport_configuration(
        &self,
        tag: &str,
        meta: &common::TargetMeta,
    ) -> Option<(Vec<IpAddr>, Vec<String>)> {
        let server = self.options.dns.servers.iter().find(|s| s.tag == tag)?;
        match &server.kind {
            common::DnsServerKind::Local { .. }
            | common::DnsServerKind::Dhcp { .. }
            | common::DnsServerKind::Resolved { .. }
            | common::DnsServerKind::Endpoint { .. } => {
                Some((meta.dns_servers.clone(), meta.dns_search_domains.clone()))
            }
            _ => None,
        }
    }

    /// `preferred_by` (route/rule/rule_item_preferred_by.go
    /// for route rules, rule_item_preferred_by_dns.go for
    /// DNS rules): DNS context names transports whose
    /// PreferredDomain covers the query domain; route
    /// context names outbounds/endpoints whose preferred
    /// routes cover the destination domain or addresses
    /// (wireguard allowed_ips; bridge in pre-match).
    pub(crate) fn preferred_by_matches(
        &self,
        tags: &[String],
        target: &Target,
        host: &str,
    ) -> bool {
        let meta = &target.meta;
        if meta.preferred_by.iter().any(|tag| tags.contains(tag)) {
            return true;
        }
        if meta.preferred_by_dns_context {
            if host.is_empty() || host.parse::<IpAddr>().is_ok() {
                return false;
            }
            let preferred = self
                .host_opt()
                .map(|ctx| ctx.dns_preferred_by(host))
                .unwrap_or_default();
            return tags.iter().any(|tag| preferred.contains(tag));
        }
        let addresses: Vec<IpAddr> = target
            .host
            .parse()
            .into_iter()
            .chain(meta.destination_ips.iter().copied())
            .chain(meta.route_only_destination_ips.iter().copied())
            .chain(meta.response_ips.iter().copied())
            .collect();
        tags.iter().any(|tag| {
            if let Some(endpoint) = self.options.endpoints.iter().find(|e| &e.tag == tag) {
                if let common::EndpointKind::WireGuard(options) = &endpoint.kind {
                    return addresses.iter().any(|ip| {
                        options
                            .peers
                            .iter()
                            .any(|peer| cidr_match(&peer.allowed_ips, *ip))
                    });
                }
                return false;
            }
            matches!(
                self.host_opt().and_then(|ctx| ctx.kind_clone(tag)),
                Some(common::OutboundKind::Bridge { .. })
            ) && meta.pre_match
                && !addresses.is_empty()
                && addresses.iter().any(|ip| !is_private_ip(*ip))
        })
    }

    pub fn conditions_match(&self, c: &Conditions, target: &Target, match_source: bool) -> bool {
        let meta = &target.meta;
        // Domain conditions match the sniffed domain when set
        // (adapter.InboundContext.Domain), else the destination.
        let strategy = c
            .domain_match_strategy
            .as_deref()
            .or(self.options.route.default_domain_match_strategy.as_deref())
            .unwrap_or("as_is");
        let dest_is_domain = target.host.parse::<IpAddr>().is_err();
        let host = match strategy {
            "prefer_fqdn" => {
                if dest_is_domain {
                    target.host.clone()
                } else {
                    meta.sniffed_domain.clone().unwrap_or_default()
                }
            }
            "prefer_sniffhost" => meta
                .sniffed_domain
                .clone()
                .unwrap_or_else(|| target.host.clone()),
            "fqdn_only" => {
                if dest_is_domain {
                    target.host.clone()
                } else {
                    String::new()
                }
            }
            "sniffhost_only" => meta.sniffed_domain.clone().unwrap_or_default(),
            _ => meta
                .sniffed_domain
                .clone()
                .unwrap_or_else(|| target.host.clone()),
        }
        .to_ascii_lowercase();
        let dest_ip: Option<IpAddr> = target.host.parse().ok();
        let mut matched = true;
        let mut check = |ok: bool| {
            if matched && !ok {
                matched = false;
            }
        };
        if !c.inbound.is_empty() {
            check(c.inbound.contains(&target.inbound));
        }
        if let Some(version) = c.ip_version {
            check(dest_ip.is_some_and(|ip| {
                if version == 4 {
                    ip.is_ipv4()
                } else {
                    ip.is_ipv6()
                }
            }));
        }
        if !c.network.is_empty() {
            check(c.network.contains(&target.network));
        }
        if !c.auth_user.is_empty() {
            check(
                meta.auth_user
                    .as_ref()
                    .is_some_and(|u| c.auth_user.contains(u)),
            );
        }
        if !c.protocol.is_empty() {
            check(
                meta.protocol
                    .as_ref()
                    .is_some_and(|p| c.protocol.contains(p)),
            );
        }
        if !c.client.is_empty() {
            check(meta.client.as_ref().is_some_and(|p| c.client.contains(p)));
        }
        // Destination-address items are one OR group
        // (rule_abstract.go evaluateGroups matchAnyItem):
        // domain/domain_suffix/domain_keyword/domain_regex/
        // adguard_domain alternatives, not AND. The domain
        // items match metadata.Domain else Destination.Fqdn
        // and never an empty host (rule_item_domain*.go
        // Match): an IP destination without a sniffed domain
        // has no domain host, so e.g. domain_keyword [""]
        // or domain_regex ["^$"] cannot match it.
        let domain_host: &str = if host.parse::<IpAddr>().is_ok() {
            ""
        } else {
            &host
        };
        let domain_group = [
            (!c.domain.is_empty()).then(|| {
                !domain_host.is_empty()
                    && c.domain.iter().any(|d| d.eq_ignore_ascii_case(domain_host))
            }),
            (!c.domain_suffix.is_empty()).then(|| {
                !domain_host.is_empty()
                    && c.domain_suffix.iter().any(|s| {
                        let s = s.trim_start_matches('.').to_ascii_lowercase();
                        !s.is_empty()
                            && (domain_host == s || domain_host.ends_with(&format!(".{s}")))
                    })
            }),
            (!c.domain_keyword.is_empty()).then(|| {
                !domain_host.is_empty()
                    && c.domain_keyword
                        .iter()
                        .any(|k| domain_host.contains(&k.to_ascii_lowercase()))
            }),
            (!c.domain_regex.is_empty()).then(|| {
                !domain_host.is_empty()
                    && c.domain_regex.iter().any(|pattern| {
                        regex::Regex::new(pattern).is_ok_and(|re| re.is_match(domain_host))
                    })
            }),
            c.domain_is_ech.then_some(meta.domain_is_ech),
            (!c.adguard_domain.is_empty() || c.adguard_set.is_some()).then(|| {
                !domain_host.is_empty()
                    && (c
                        .adguard_domain
                        .iter()
                        .any(|line| adguard_match(line, domain_host))
                        || c.adguard_set.as_ref().is_some_and(|set| {
                            set.lines().any(|line| adguard_match(line, domain_host))
                        }))
            }),
            c.domain_set
                .as_ref()
                .map(|set| !domain_host.is_empty() && set.matches(domain_host)),
        ];
        let domain_ok = domain_group
            .iter()
            .any(|item| item.is_some())
            .then(|| domain_group.contains(&Some(true)));
        // Source-address items are one OR group
        // (rule_abstract.go evaluateGroups:
        // sourceAddressItems matchAnyItem), as are the
        // source-port and destination-port groups below.
        // rule_item_ip_is_private.go: an absent source
        // address is the zero Addr, which is not public.
        let mut source_group: Vec<bool> = Vec::new();
        if !c.source_ip_cidr.is_empty() || !c.source_ip_ranges.is_empty() {
            source_group.push(meta.source_ip.is_some_and(|ip| {
                cidr_match(&c.source_ip_cidr, ip) || c.source_ip_ranges.contains(ip)
            }));
        }
        if c.source_ip_is_private {
            source_group.push(meta.source_ip.is_none_or(is_private_ip));
        }
        // Destination IP items (ip_cidr / ip_is_private /
        // ip_accept_any): legacy DNS pre-match defers them
        // (IgnoreDestinationIPCIDRMatch, unless matching the
        // source), and the legacy response check ORs them
        // with the domain items as one destination-address
        // group (rule_abstract.go evaluateGroups).
        let defer_ip = meta.ignore_destination_ip_cidr && !match_source;
        let mut cidr_ok: Option<bool> = None;
        let mut private_ok: Option<bool> = None;
        if !defer_ip && (!c.ip_cidr.is_empty() || !c.ip_ranges.is_empty() || c.ip_set_present) {
            // rule_item_rule_set.go: rule_set_ip_cidr_match_source
            // matches ip_cidr against the source address.
            let ip = if match_source {
                meta.source_ip
            } else {
                dest_ip
            };
            // rule_item_cidr.go accept-empty: inside a
            // rule-set referenced with
            // rule_set_ip_cidr_accept_empty, the destination
            // item matches when no address is available
            // (never for source matching).
            let accept_empty = meta.ip_cidr_accept_empty
                && !match_source
                && dest_ip.is_none()
                && meta.response_ips.is_empty();
            cidr_ok = Some(
                accept_empty
                    || ip.is_some_and(|ip| cidr_match(&c.ip_cidr, ip) || c.ip_ranges.contains(ip))
                    || meta
                        .response_ips
                        .iter()
                        .any(|ip| cidr_match(&c.ip_cidr, *ip) || c.ip_ranges.contains(*ip)),
            );
        }
        if !defer_ip && c.ip_is_private {
            private_ok = Some(
                dest_ip.is_some_and(is_private_ip)
                    || meta.response_ips.iter().any(|ip| is_private_ip(*ip)),
            );
        }
        // Destination-address group (evaluateGroups):
        // domain items and destination IP items are
        // alternatives in one OR group, in route, DNS and
        // headless rules alike. With
        // rule_set_ip_cidr_match_source the IP items join
        // the source-address group instead and the
        // destination group is the domain items alone.
        let mut ip_ok = match (cidr_ok, private_ok) {
            (Some(cidr), Some(private)) => Some(cidr || private),
            (Some(cidr), None) => Some(cidr),
            (None, Some(private)) => Some(private),
            (None, None) => None,
        };
        if match_source {
            if let Some(ip) = ip_ok {
                source_group.push(ip);
            }
            if let Some(domain) = domain_ok {
                check(domain);
            }
        } else {
            if meta.ip_accept_any {
                ip_ok = Some(ip_ok.unwrap_or(false) || !meta.response_ips.is_empty());
            }
            match (domain_ok, ip_ok) {
                (Some(domain), Some(ip)) => check(domain || ip),
                (Some(domain), None) => check(domain),
                (None, Some(ip)) => check(ip),
                (None, None) => {}
            }
        }
        if !source_group.is_empty() {
            check(source_group.iter().any(|ok| *ok));
        }
        let mut source_port_group: Vec<bool> = Vec::new();
        if !c.source_port.is_empty() {
            source_port_group.push(meta.source_port.is_some_and(|p| c.source_port.contains(&p)));
        }
        if !c.source_port_range.is_empty() {
            source_port_group.push(meta.source_port.is_some_and(|p| {
                c.source_port_range
                    .iter()
                    .filter_map(|r| parse_port_range(r))
                    .any(|(start, end)| p >= start && p <= end)
            }));
        }
        if !source_port_group.is_empty() {
            check(source_port_group.iter().any(|ok| *ok));
        }
        let mut port_group: Vec<bool> = Vec::new();
        if !c.port.is_empty() {
            port_group.push(c.port.contains(&target.port));
        }
        if !c.port_range.is_empty() {
            port_group.push(
                c.port_range
                    .iter()
                    .filter_map(|r| parse_port_range(r))
                    .any(|(start, end)| target.port >= start && target.port <= end),
            );
        }
        if !port_group.is_empty() {
            check(port_group.iter().any(|ok| *ok));
        }
        if !c.process_name.is_empty() {
            check(
                meta.process_name
                    .as_ref()
                    .is_some_and(|p| c.process_name.contains(p)),
            );
        }
        if !c.process_path.is_empty() {
            check(
                meta.process_path
                    .as_ref()
                    .is_some_and(|p| c.process_path.contains(p)),
            );
        }
        if !c.process_path_regex.is_empty() {
            check(meta.process_path.as_ref().is_some_and(|p| {
                c.process_path_regex
                    .iter()
                    .any(|pattern| regex::Regex::new(pattern).is_ok_and(|re| re.is_match(p)))
            }));
        }
        if !c.package_name.is_empty() {
            check(
                meta.package_name
                    .as_ref()
                    .is_some_and(|p| c.package_name.contains(p)),
            );
        }
        if !c.package_name_regex.is_empty() {
            check(meta.package_name.as_ref().is_some_and(|p| {
                c.package_name_regex
                    .iter()
                    .any(|pattern| regex::Regex::new(pattern).is_ok_and(|re| re.is_match(p)))
            }));
        }
        if !c.user.is_empty() {
            check(meta.user.as_ref().is_some_and(|u| c.user.contains(u)));
        }
        if !c.user_id.is_empty() {
            check(meta.user_id.is_some_and(|id| c.user_id.contains(&id)));
        }
        if !c.clash_mode.is_empty() {
            check(
                meta.clash_mode
                    .as_ref()
                    .is_some_and(|m| c.clash_mode.iter().any(|w| w.eq_ignore_ascii_case(m))),
            );
        }
        if !c.network_type.is_empty() {
            check(
                meta.network_type
                    .as_ref()
                    .is_some_and(|t| c.network_type.contains(t)),
            );
        }
        if c.network_is_expensive {
            check(meta.network_is_expensive == Some(true));
        }
        if c.network_is_constrained {
            check(meta.network_is_constrained == Some(true));
        }
        if !c.wifi_ssid.is_empty() {
            check(
                meta.wifi_ssid
                    .as_ref()
                    .is_some_and(|s| c.wifi_ssid.contains(s)),
            );
        }
        if !c.wifi_bssid.is_empty() {
            check(
                meta.wifi_bssid
                    .as_ref()
                    .is_some_and(|s| c.wifi_bssid.iter().any(|w| w.eq_ignore_ascii_case(s))),
            );
        }
        if !c.gateway_mac_address.is_empty() {
            // route/rule/rule_item_gateway_mac_address.go:
            // any current gateway MAC in the configured set,
            // both sides normalized via net.ParseMAC (an
            // unparseable configured value never matches;
            // no gateway MACs resolved = no match).
            check(meta.gateway_mac_addresses.iter().any(|mac| {
                common::normalize_mac_address(mac).is_some_and(|mac| {
                    c.gateway_mac_address.iter().any(|wanted| {
                        common::normalize_mac_address(wanted).as_deref() == Some(mac.as_str())
                    })
                })
            }));
        }
        if !c.source_mac_address.is_empty() {
            check(meta.source_mac_address.as_ref().is_some_and(|m| {
                c.source_mac_address
                    .iter()
                    .any(|w| w.eq_ignore_ascii_case(m))
            }));
        }
        if !c.source_hostname.is_empty() {
            check(
                meta.source_hostname
                    .as_ref()
                    .is_some_and(|h| c.source_hostname.contains(h)),
            );
        }
        if !c.interface_address.is_empty() {
            check(c.interface_address.iter().any(|(name, prefixes)| {
                meta.host_interfaces
                    .iter()
                    .filter(|(iface, _, _)| name.is_empty() || iface == name)
                    .flat_map(|(_, _, addrs)| addrs.iter())
                    .chain(meta.interface_addresses.iter().filter(|_| name.is_empty()))
                    .any(|ip| cidr_match(prefixes, *ip))
            }));
        }
        if !c.network_interface_address.is_empty() {
            check(c.network_interface_address.iter().any(|(kind, prefixes)| {
                meta.host_interfaces
                    .iter()
                    .filter(|(_, iface_type, _)| iface_type == kind)
                    .flat_map(|(_, _, addrs)| addrs.iter())
                    .any(|ip| cidr_match(prefixes, *ip))
            }));
        }
        if !c.default_interface_address.is_empty() {
            check(
                meta.interface_addresses
                    .iter()
                    .chain(
                        meta.host_interfaces
                            .iter()
                            .flat_map(|(_, _, addrs)| addrs.iter()),
                    )
                    .any(|ip| cidr_match(&c.default_interface_address, *ip)),
            );
        }
        if !c.preferred_by.is_empty() {
            check(self.preferred_by_matches(&c.preferred_by, target, &host));
        }
        if !c.dns_server_address.is_empty() {
            // rule_item_dns_server_address.go: every map
            // entry must match its own transport's server
            // addresses (AND across entries, OR within).
            check(c.dns_server_address.iter().all(|(tag, prefixes)| {
                self.dns_transport_configuration(tag, meta)
                    .is_some_and(|(addresses, _)| {
                        addresses.iter().any(|ip| cidr_match(prefixes, *ip))
                    })
            }));
        }
        if !c.dns_search_domain.is_empty() {
            // rule_item_dns_search_domain.go: same AND
            // across entries; domains compare canonical
            // (lowercase, trailing dot).
            let canonical =
                |domain: &str| format!("{}.", domain.trim_end_matches('.').to_ascii_lowercase());
            check(c.dns_search_domain.iter().all(|(tag, domains)| {
                self.dns_transport_configuration(tag, meta)
                    .is_some_and(|(_, search)| {
                        search.iter().any(|domain| {
                            domains
                                .iter()
                                .any(|want| canonical(want) == canonical(domain))
                        })
                    })
            }));
        }
        if !c.geoip.is_empty() || !c.geosite.is_empty() || !c.source_geoip.is_empty() {
            check(self.geo_conditions_match(c, target, &host));
        }
        if !c.query_type.is_empty() {
            check(meta.query_type.is_some_and(|q| c.query_type.contains(&q)));
        }
        if !c.rule_set.is_empty() {
            // The accept-empty flag applies only inside the
            // referenced set (rule_item_rule_set.go sets it
            // on the nested match context).
            let nested;
            let nested_target = if meta.ip_cidr_accept_empty != c.rule_set_ip_cidr_accept_empty {
                nested = Target {
                    meta: common::TargetMeta {
                        ip_cidr_accept_empty: c.rule_set_ip_cidr_accept_empty,
                        ..target.meta.clone()
                    },
                    ..target.clone()
                };
                &nested
            } else {
                target
            };
            check(c.rule_set.iter().any(|tag| {
                self.rule_set_matches(tag, nested_target, c.rule_set_ip_cidr_match_source)
            }));
        }
        matched ^ c.invert
    }
}

pub(crate) use common::cidr_match;

/// route/rule/rule_item_ip_is_private.go (!IsPublicAddr).
pub fn is_private_ip(ip: IpAddr) -> bool {
    // rule_item_ip_is_private.go: !network.IsPublicAddr —
    // private (RFC1918/ULA/CGNAT), loopback, multicast,
    // link-local unicast, interface-local multicast and
    // the unspecified address all count as private.
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// AdGuard domain line matching (adguard_matcher.go semantics,
/// simplified to recovered lines): `||domain^` suffix, `|domain`
/// prefix, `domain^` exact-ish end, plain substring.
pub(crate) fn adguard_match(line: &str, host: &str) -> bool {
    let line = line.to_ascii_lowercase();
    if let Some(rest) = line.strip_prefix("||") {
        let domain = rest.trim_end_matches('^');
        return host == domain || host.ends_with(&format!(".{domain}"));
    }
    if let Some(rest) = line.strip_prefix('|') {
        return host.starts_with(rest.trim_end_matches('^'));
    }
    if let Some(rest) = line.strip_suffix('^') {
        return host == rest || host.ends_with(&format!(".{rest}"));
    }
    host.contains(&line)
}
