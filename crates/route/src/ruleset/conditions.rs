//! Split from `ruleset.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

// route/rule/match_state.go. Alternatives within an address/port
// group are ORed, including items supplied by a mergeable rule-set.
// Different groups and the remaining metadata conditions are ANDed.
#[derive(Clone, Copy, Default)]
pub(super) struct Groups {
    required: u8,
    satisfied: u8,
}

impl Groups {
    const SOURCE: u8 = 1;
    const SOURCE_PORT: u8 = 2;
    const DESTINATION: u8 = 4;
    const DESTINATION_PORT: u8 = 8;

    fn add(&mut self, bit: u8, matched: bool) {
        self.required |= bit;
        if matched {
            self.satisfied |= bit;
        }
    }
    pub(super) fn done(self) -> bool {
        self.required & !self.satisfied == 0
    }
}

impl RouteManager {
    pub fn geo_conditions_match(&self, c: &Conditions, target: &Target, host: &str) -> bool {
        // Clone the database handle and drop the lock
        // before matching.
        let db = self.geo_db.lock().unwrap().clone();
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
    pub(crate) fn dns_transport_configuration<'a>(
        &self,
        tag: &str,
        meta: &'a common::TargetMeta,
    ) -> Option<(&'a [IpAddr], &'a [String])> {
        let server = self.options.dns.servers.iter().find(|s| s.tag == tag)?;
        match &server.kind {
            common::DnsServerKind::Local { .. }
            | common::DnsServerKind::Dhcp { .. }
            | common::DnsServerKind::Resolved { .. }
            | common::DnsServerKind::Endpoint { .. } => {
                // Matching only needs read-only views. Cloning both
                // vectors here made every DNS address/search rule
                // allocate on the hot path.
                Some((&meta.dns_servers, &meta.dns_search_domains))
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
    /// (wireguard allowed_ips statically; running endpoint
    /// nodes for negotiated routes, e.g. MASQUE client
    /// peer advertisements / server ContainsRoute with the
    /// protocol filter; bridge in pre-match).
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
                    // Legacy: allowed_ips prefixes. New peer
                    // mode: first peer default route covers
                    // everything (official PreferredAddress
                    // over the effective allowed set). A
                    // derived peer endpoint covers everything
                    // through its peer stack.
                    if endpoint.derived.is_some() {
                        return !addresses.is_empty();
                    }
                    return addresses.iter().any(|ip| options.covers_destination(*ip));
                }
                // Negotiated-route endpoints (MASQUE
                // client/server): the running node decides;
                // not started / not ready reads false.
                let domain = if !meta.preferred_by_dns_context && host.parse::<IpAddr>().is_ok() {
                    ""
                } else {
                    host
                };
                return self.host_opt().is_some_and(|ctx| {
                    ctx.endpoint_preferred(tag, &target.network, domain, &addresses)
                });
            }
            self.host_opt().is_some_and(|ctx| {
                let domain = if !meta.preferred_by_dns_context && host.parse::<IpAddr>().is_ok() {
                    ""
                } else {
                    host
                };
                ctx.endpoint_preferred(tag, &target.network, domain, &addresses)
            }) || matches!(
                self.host_opt().and_then(|ctx| ctx.kind_clone(tag)),
                Some(common::OutboundKind::Bridge { .. })
            ) && meta.pre_match
                && !addresses.is_empty()
                && addresses.iter().any(|ip| !is_private_ip(*ip))
        })
    }

    pub fn conditions_match(&self, c: &Conditions, target: &Target, match_source: bool) -> bool {
        self.match_with_groups(c, target, match_source, Groups::default())
    }

    pub(super) fn match_with_groups(
        &self,
        c: &Conditions,
        target: &Target,
        match_source: bool,
        mut groups: Groups,
    ) -> bool {
        let meta = &target.meta;
        let dest_ip: Option<IpAddr> = if meta.preferred_by_dns_context {
            None
        } else {
            target.host.parse().ok()
        };
        // All present conditions must match (AND); the
        // first failing term decides the whole rule
        // (`matched` false, negated by `invert`), so
        // evaluation short-circuits instead of walking
        // every item — in particular a failing cheap term
        // never reaches the domain/IP groups, geo lookup
        // or nested rule-set match below.
        macro_rules! check {
            ($ok:expr) => {
                if !($ok) {
                    return c.invert;
                }
            };
        }
        if !c.inbound.is_empty() {
            check!(c.inbound.contains(&target.inbound));
        }
        if let Some(version) = c.ip_version {
            // Route rules follow the effective destination after a
            // resolve or route-options rewrite. The retained
            // original family is only the DNS query-type marker and
            // must not make an IPv4 rewrite to a domain/IPv6 keep
            // matching an IPv4 rule. DNS rules still use that marker
            // through the preferred_by_dns_context branch.
            check!(effective_ip_version(target) == Some(version));
        }
        if !c.network.is_empty() {
            check!(c.network.contains(&target.network));
        }
        if !c.auth_user.is_empty() {
            check!(meta
                .auth_user
                .as_ref()
                .is_some_and(|u| c.auth_user.contains(u)));
        }
        if !c.protocol.is_empty() {
            check!(meta
                .protocol
                .as_ref()
                .is_some_and(|p| c.protocol.contains(p)));
        }
        if !c.client.is_empty() {
            check!(meta.client.as_ref().is_some_and(|p| c.client.contains(p)));
        }
        // Domain conditions match the sniffed domain when set
        // (adapter.InboundContext.Domain), else the destination.
        // The host string is only materialized when a domain
        // item, preferred_by or geosite needs it, and only
        // allocated when it actually contains uppercase.
        let domain_present = !c.domain.is_empty()
            || !c.domain_suffix.is_empty()
            || !c.domain_keyword.is_empty()
            || !c.domain_regex.is_empty()
            || c.domain_is_ech
            || !c.adguard_domain.is_empty()
            || c.adguard_set.is_some()
            || c.domain_set.is_some();
        let host: std::borrow::Cow<'_, str> =
            if domain_present || !c.preferred_by.is_empty() || !c.geosite.is_empty() {
                let strategy = c
                    .domain_match_strategy
                    .as_deref()
                    .or(self.options.route.default_domain_match_strategy.as_deref())
                    .unwrap_or("as_is");
                let sniffed = meta.sniffed_domain.as_deref().filter(|s| !s.is_empty());
                let picked: &str = match strategy {
                    "prefer_fqdn" => {
                        if dest_ip.is_none() {
                            &target.host
                        } else {
                            sniffed.unwrap_or_default()
                        }
                    }
                    "fqdn_only" => {
                        if dest_ip.is_none() {
                            &target.host
                        } else {
                            ""
                        }
                    }
                    "sniffhost_only" => sniffed.unwrap_or_default(),
                    _ => sniffed.unwrap_or(&target.host),
                };
                // adapter/inbound.go NormalizeDomainForMatch strips just one root dot.
                let picked = picked.strip_suffix('.').unwrap_or(picked);
                if !picked.is_ascii() {
                    picked.to_lowercase().into()
                } else if picked.bytes().any(|b| b.is_ascii_uppercase()) {
                    picked.to_ascii_lowercase().into()
                } else {
                    picked.into()
                }
            } else {
                "".into()
            };
        // Destination-address items are one OR group
        // (rule_abstract.go evaluateGroups matchAnyItem):
        // domain/domain_suffix/domain_keyword/domain_regex/
        // adguard_domain alternatives, not AND, evaluated
        // lazily until one matches. The domain items match
        // metadata.Domain else Destination.Fqdn and never
        // an empty host (rule_item_domain*.go Match): an IP
        // destination without a sniffed domain has no
        // domain host, so e.g. domain_keyword [""] or
        // domain_regex ["^$"] cannot match it.
        let domain_host: &str = if !meta.preferred_by_dns_context && host.parse::<IpAddr>().is_ok()
        {
            ""
        } else {
            &host
        };
        let domain_ok: Option<bool> = domain_present.then(|| {
            if domain_host.is_empty() {
                return c.domain_is_ech && meta.domain_is_ech;
            }
            domain_list_matches(c, domain_host)
                || c.domain_keyword
                    .iter()
                    .any(|keyword| domain_host.contains(keyword))
                || regex_any(
                    &c.domain_regex_compiled,
                    &c.domain_regex,
                    c.precompiled,
                    domain_host,
                )
                || (c.domain_is_ech && meta.domain_is_ech)
                || c.adguard_compiled
                    .as_ref()
                    .is_some_and(|set| set.matches(domain_host))
                || (!c.precompiled
                    && !c.adguard_domain.is_empty()
                    && common::AdguardSet::from_lines(&c.adguard_domain).matches(domain_host))
                || c.adguard_set
                    .as_ref()
                    .is_some_and(|set| set.matches(domain_host))
                || c.domain_set
                    .as_ref()
                    .is_some_and(|set| set.matches(domain_host))
        });
        // Destination IP items (ip_cidr / ip_is_private /
        // ip_accept_any): legacy DNS pre-match defers them
        // (IgnoreDestinationIPCIDRMatch, unless matching the
        // source), and the legacy response check ORs them
        // with the domain items as one destination-address
        // group (rule_abstract.go evaluateGroups). When the
        // domain items already satisfy the group the IP
        // items are not evaluated at all.
        let defer_ip = meta.ignore_destination_ip_cidr && !match_source;
        let cidr_present =
            !defer_ip && (!c.ip_cidr.is_empty() || !c.ip_ranges.is_empty() || c.ip_set_present);
        let private_present = !defer_ip && c.ip_is_private;
        let ip_ok: Option<bool> = if !match_source && domain_ok == Some(true) {
            // Destination group already satisfied.
            Some(true)
        } else if cidr_present || private_present {
            Some(
                (cidr_present && {
                    // rule_item_rule_set.go:
                    // rule_set_ip_cidr_match_source matches
                    // ip_cidr against the source address.
                    let ip = if match_source {
                        meta.source_ip
                    } else {
                        dest_ip
                    };
                    // rule_item_cidr.go accept-empty: inside a
                    // rule-set referenced with
                    // rule_set_ip_cidr_accept_empty, the
                    // destination item matches when no
                    // address is available (never for source
                    // matching).
                    let accept_empty = meta.ip_cidr_accept_empty
                        && !match_source
                        && dest_ip.is_none()
                        && meta.response_ips.is_empty();
                    accept_empty
                        || ip.is_some_and(|ip| ip_cidr_matches(c, ip))
                        || (!match_source
                            && dest_ip.is_none()
                            && meta.response_ips.iter().any(|ip| ip_cidr_matches(c, *ip)))
                }) || (private_present
                    && (dest_ip.is_some_and(is_private_ip)
                        || (dest_ip.is_none()
                            && meta.response_ips.iter().any(|ip| is_private_ip(*ip))))),
            )
        } else {
            None
        };
        // Source-address items are one OR group
        // (rule_abstract.go evaluateGroups:
        // sourceAddressItems matchAnyItem), as are the
        // source-port and destination-port groups below.
        // rule_item_ip_is_private.go: an absent source
        // address is the zero Addr, which is not public.
        // With rule_set_ip_cidr_match_source the IP items
        // join the source-address group instead and the
        // destination group is the domain items alone.
        if match_source {
            if let Some(domain) = domain_ok {
                groups.add(Groups::DESTINATION, domain);
            }
        } else {
            let mut ip_ok = ip_ok;
            if meta.ip_accept_any {
                ip_ok = Some(ip_ok.unwrap_or(false) || !meta.response_ips.is_empty());
            }
            match (domain_ok, ip_ok) {
                (Some(domain), Some(ip)) => groups.add(Groups::DESTINATION, domain || ip),
                (Some(domain), None) => groups.add(Groups::DESTINATION, domain),
                (None, Some(ip)) => groups.add(Groups::DESTINATION, ip),
                (None, None) => {}
            }
        }
        let source_present = !c.source_ip_cidr.is_empty()
            || !c.source_ip_ranges.is_empty()
            || c.source_ip_is_private
            || (match_source && ip_ok.is_some());
        if source_present {
            groups.add(
                Groups::SOURCE,
                ((!c.source_ip_cidr.is_empty() || !c.source_ip_ranges.is_empty())
                    && meta
                        .source_ip
                        .is_some_and(|ip| source_ip_cidr_matches(c, ip)))
                    || (c.source_ip_is_private && meta.source_ip.is_none_or(is_private_ip))
                    || (match_source && ip_ok == Some(true)),
            );
        }
        if !c.source_port.is_empty() || !c.source_port_range.is_empty() {
            groups.add(
                Groups::SOURCE_PORT,
                meta.source_port.is_some_and(|p| {
                    c.source_port.contains(&p)
                        || port_range_matches(&c.source_port_ranges, &c.source_port_range, c, p)
                }),
            );
        }
        if !c.port.is_empty() || !c.port_range.is_empty() {
            groups.add(
                Groups::DESTINATION_PORT,
                c.port.contains(&target.port)
                    || port_range_matches(&c.port_ranges, &c.port_range, c, target.port),
            );
        }
        if c.rule_set.is_empty() {
            check!(groups.done());
        }
        if !c.process_name.is_empty() {
            check!(meta
                .process_name
                .as_ref()
                .is_some_and(|p| process_matches(&c.process_name, p)));
        }
        if !c.process_path.is_empty() {
            check!(meta
                .process_path
                .as_ref()
                .is_some_and(|p| process_matches(&c.process_path, p)));
        }
        if !c.process_path_regex.is_empty() {
            check!(meta.process_path.as_ref().is_some_and(|p| {
                regex_any(
                    &c.process_path_regex_compiled,
                    &c.process_path_regex,
                    c.precompiled,
                    p,
                )
            }));
        }
        if !c.package_name.is_empty() {
            check!(meta
                .package_name
                .as_ref()
                .is_some_and(|p| c.package_name.contains(p)));
        }
        if !c.package_name_regex.is_empty() {
            check!(meta.package_name.as_ref().is_some_and(|p| {
                regex_any(
                    &c.package_name_regex_compiled,
                    &c.package_name_regex,
                    c.precompiled,
                    p,
                )
            }));
        }
        if !c.user.is_empty() {
            check!(meta.user.as_ref().is_some_and(|u| c.user.contains(u)));
        }
        if !c.user_id.is_empty() {
            check!(meta.user_id.is_some_and(|id| c.user_id.contains(&id)));
        }
        if !c.clash_mode.is_empty() {
            check!(meta
                .clash_mode
                .as_ref()
                .is_some_and(|m| c.clash_mode.iter().any(|w| w.eq_ignore_ascii_case(m))));
        }
        if !c.network_type.is_empty() {
            check!(meta
                .network_type
                .as_ref()
                .is_some_and(|t| c.network_type.contains(t)));
        }
        if c.network_is_expensive {
            check!(meta.network_is_expensive == Some(true));
        }
        if c.network_is_constrained {
            check!(meta.network_is_constrained == Some(true));
        }
        if !c.wifi_ssid.is_empty() {
            check!(meta
                .wifi_ssid
                .as_ref()
                .is_some_and(|s| c.wifi_ssid.contains(s)));
        }
        if !c.wifi_bssid.is_empty() {
            check!(meta.wifi_bssid.as_ref().is_some_and(|s| {
                let current = wifi_bssid_key(s);
                c.wifi_bssid.iter().any(|w| wifi_bssid_key(w) == current)
            }));
        }
        if !c.gateway_mac_address.is_empty() {
            // route/rule/rule_item_gateway_mac_address.go:
            // any current gateway MAC in the configured set,
            // both sides normalized via net.ParseMAC (an
            // unparseable configured value never matches;
            // no gateway MACs resolved = no match). The
            // configured side is normalized at build time.
            check!(meta.gateway_mac_addresses.iter().any(|mac| {
                common::normalize_mac_address(mac).is_some_and(|mac| {
                    if c.precompiled {
                        c.gateway_mac_normalized.iter().any(|wanted| wanted == &mac)
                    } else {
                        c.gateway_mac_address.iter().any(|wanted| {
                            common::normalize_mac_address(wanted).as_deref() == Some(mac.as_str())
                        })
                    }
                })
            }));
        }
        if !c.source_mac_address.is_empty() {
            check!(meta.source_mac_address.as_ref().is_some_and(|m| {
                c.source_mac_address
                    .iter()
                    .any(|w| w.eq_ignore_ascii_case(m))
            }));
        }
        if !c.source_hostname.is_empty() {
            check!(meta
                .source_hostname
                .as_ref()
                .is_some_and(|h| c.source_hostname.contains(h)));
        }
        if !c.interface_address.is_empty() {
            check!(interface_address_matches(c, meta, false));
        }
        if !c.network_interface_address.is_empty() {
            check!(interface_address_matches(c, meta, true));
        }
        if !c.default_interface_address.is_empty() {
            check!(meta
                .interface_addresses
                .iter()
                .chain(
                    meta.host_interfaces
                        .iter()
                        .flat_map(|(_, _, addrs)| addrs.iter()),
                )
                .any(|ip| {
                    if c.precompiled {
                        c.default_interface_address_ranges.contains(*ip)
                    } else {
                        cidr_match(&c.default_interface_address, *ip)
                    }
                }));
        }
        if !c.preferred_by.is_empty() {
            check!(self.preferred_by_matches(&c.preferred_by, target, &host));
        }
        if !c.dns_server_address.is_empty() {
            // rule_item_dns_server_address.go: every map
            // entry must match its own transport's server
            // addresses (AND across entries, OR within).
            if c.precompiled {
                check!(c.dns_server_address_ranges.iter().all(|(tag, ranges)| {
                    self.dns_transport_configuration(tag, meta)
                        .is_some_and(|(addresses, _)| {
                            addresses.iter().any(|ip| ranges.contains(*ip))
                        })
                }));
            } else {
                check!(c.dns_server_address.iter().all(|(tag, prefixes)| {
                    self.dns_transport_configuration(tag, meta)
                        .is_some_and(|(addresses, _)| {
                            addresses.iter().any(|ip| cidr_match(prefixes, *ip))
                        })
                }));
            }
        }
        if !c.dns_search_domain.is_empty() {
            // rule_item_dns_search_domain.go: same AND
            // across entries; domains compare canonical
            // (lowercase, trailing dot). The configured
            // side is canonicalized at build time; each
            // host search domain is canonicalized once.
            let canonical =
                |domain: &str| format!("{}.", domain.trim_end_matches('.').to_ascii_lowercase());
            if c.precompiled {
                check!(c.dns_search_domain_canonical.iter().all(|(tag, domains)| {
                    self.dns_transport_configuration(tag, meta)
                        .is_some_and(|(_, search)| {
                            search
                                .iter()
                                .any(|domain| domains.contains(&canonical(domain)))
                        })
                }));
            } else {
                check!(c.dns_search_domain.iter().all(|(tag, domains)| {
                    self.dns_transport_configuration(tag, meta)
                        .is_some_and(|(_, search)| {
                            search.iter().any(|domain| {
                                let domain = canonical(domain);
                                domains.iter().any(|want| canonical(want) == domain)
                            })
                        })
                }));
            }
        }
        if !c.geoip.is_empty() || !c.geosite.is_empty() || !c.source_geoip.is_empty() {
            check!(self.geo_conditions_match(c, target, &host));
        }
        if !c.query_type.is_empty() {
            check!(meta.query_type.is_some_and(|q| c.query_type.contains(&q)));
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
            check!(c.rule_set.iter().any(|tag| {
                self.rule_set_matches_groups(
                    tag,
                    nested_target,
                    c.rule_set_ip_cidr_match_source,
                    groups,
                )
            }));
        }
        !c.invert
    }
}

/// Return the family that will be used by the current route walk.
/// A literal destination wins, then resolved destination addresses,
/// then route-only and response addresses. The latter two are kept
/// separate because route_only affects dialing, while both feed the
/// rule re-walk. DNS rule matching has no socket destination and uses
/// its query type instead.
fn effective_ip_version(target: &Target) -> Option<u8> {
    if target.meta.preferred_by_dns_context {
        return target
            .meta
            .original_ip_version
            .filter(|version| matches!(version, 4 | 6));
    }
    let ip = target
        .host
        .parse::<IpAddr>()
        .ok()
        .or_else(|| target.meta.destination_ips.first().copied())
        .or_else(|| target.meta.route_only_destination_ips.first().copied())
        .or_else(|| target.meta.response_ips.first().copied())?;
    Some(if ip.is_ipv4() { 4 } else { 6 })
}

/// Regex item match over the build-time compiled forms;
/// hand-built (non-precompiled) conditions fall back to
/// compiling per match, as before.
fn regex_any(
    compiled: &[Option<regex::Regex>],
    patterns: &[String],
    precompiled: bool,
    text: &str,
) -> bool {
    if precompiled {
        compiled
            .iter()
            .any(|re| re.as_ref().is_some_and(|re| re.is_match(text)))
    } else {
        patterns
            .iter()
            .any(|pattern| regex::Regex::new(pattern).is_ok_and(|re| re.is_match(text)))
    }
}

/// Destination ip_cidr match: precompiled conditions
/// answer from the folded ranges only (no CIDR string
/// parsing per match); others keep the list path.
fn ip_cidr_matches(c: &Conditions, ip: IpAddr) -> bool {
    c.ip_ranges.contains(ip) || (!c.precompiled && cidr_match(&c.ip_cidr, ip))
}

fn source_ip_cidr_matches(c: &Conditions, ip: IpAddr) -> bool {
    c.source_ip_ranges.contains(ip) || (!c.precompiled && cidr_match(&c.source_ip_cidr, ip))
}

fn port_range_matches(ranges: &[(u16, u16)], list: &[String], c: &Conditions, port: u16) -> bool {
    if c.precompiled {
        ranges
            .iter()
            .any(|(start, end)| port >= *start && port <= *end)
    } else {
        list.iter()
            .filter_map(|r| parse_port_range(r))
            .any(|(start, end)| port >= start && port <= end)
    }
}

// route/rule/rule_item_process_name.go processMatchKey. Keep path
// regular expressions and package names case-sensitive on every platform.
fn process_matches(configured: &[String], value: &str) -> bool {
    if cfg!(any(target_os = "macos", windows)) {
        configured.iter().any(|candidate| {
            if value.is_ascii() && candidate.is_ascii() {
                value.eq_ignore_ascii_case(candidate)
            } else {
                value.to_lowercase() == candidate.to_lowercase()
            }
        })
    } else {
        configured.iter().any(|candidate| candidate == value)
    }
}

// adapter/network.go NormalizeWIFIBSSID and route/network.go UpdateWIFIState.
// Only six-octet addresses are equivalent. Compare malformed values literally
// after trimming, without allocating or rewriting exported/SRS data.
fn wifi_bssid_key(input: &str) -> Result<[u8; 6], &str> {
    let text = input.trim();
    let bytes = text.as_bytes();
    let (width, separator) = match bytes.len() {
        12 => (12, 0),
        14 => (4, b'.'),
        17 if matches!(bytes[2], b':' | b'-') => (2, bytes[2]),
        _ => return Err(text),
    };
    let mut address = [0; 6];
    let mut digits = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        if i % (width + 1) == width {
            if byte != separator {
                return Err(text);
            }
            continue;
        }
        let nibble = (byte as char).to_digit(16).ok_or(text)? as u8;
        let octet = &mut address[digits / 2];
        *octet = (*octet << 4) | nibble;
        digits += 1;
    }
    Ok(address)
}

fn domain_list_matches(c: &Conditions, host: &str) -> bool {
    if let Some(matcher) = &c.domain_matcher {
        return matcher.matches(host);
    }
    // For hand-built conditions without precompiled indexes.
    c.domain.iter().any(|d| d == host)
        || c.domain_suffix.iter().any(|suffix| {
            if suffix.is_empty() {
                return false;
            }
            if suffix.starts_with('.') {
                return host.len() > suffix.len() && host.ends_with(suffix.as_str());
            }
            host == suffix
                || host
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|s| s.ends_with('.'))
        })
}

/// `interface_address` (by name) / `network_interface_
/// address` (by type) match over precompiled ranges when
/// available, else the CIDR string lists.
fn interface_address_matches(c: &Conditions, meta: &common::TargetMeta, by_type: bool) -> bool {
    if c.precompiled {
        let entries = if by_type {
            &c.network_interface_address_ranges
        } else {
            &c.interface_address_ranges
        };
        entries.iter().any(|(key, ranges)| {
            meta.host_interfaces
                .iter()
                .filter(|(iface, iface_type, _)| {
                    if by_type {
                        iface_type == key
                    } else {
                        key.is_empty() || iface == key
                    }
                })
                .flat_map(|(_, _, addrs)| addrs.iter())
                .chain(
                    meta.interface_addresses
                        .iter()
                        .filter(|_| !by_type && key.is_empty()),
                )
                .any(|ip| ranges.contains(*ip))
        })
    } else if by_type {
        c.network_interface_address.iter().any(|(kind, prefixes)| {
            meta.host_interfaces
                .iter()
                .filter(|(_, iface_type, _)| iface_type == kind)
                .flat_map(|(_, _, addrs)| addrs.iter())
                .any(|ip| cidr_match(prefixes, *ip))
        })
    } else {
        c.interface_address.iter().any(|(name, prefixes)| {
            meta.host_interfaces
                .iter()
                .filter(|(iface, _, _)| name.is_empty() || iface == name)
                .flat_map(|(_, _, addrs)| addrs.iter())
                .chain(meta.interface_addresses.iter().filter(|_| name.is_empty()))
                .any(|ip| cidr_match(prefixes, *ip))
        })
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
