// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// How a DNS rule is being matched: the normal walk
/// (match_response bindings / anonymous response), the
/// legacy pre-match (LegacyPreMatch: destination IP items
/// deferred), or the legacy address-limit response check
/// (MatchAddressLimit against the exchange response).
#[derive(Clone, Copy)]
pub enum DnsMatchMode<'a> {
    Normal,
    LegacyPreMatch,
    AddressLimit(&'a Message),
}

impl DnsRouter {
    pub fn dns_rule_matches(
        &self,
        rule: &DnsRule,
        question: &Question,
        inbound: &str,
        state: &DnsWalkState,
        anon_override: Option<Option<usize>>,
    ) -> bool {
        self.dns_rule_matches_mode(
            rule,
            question,
            inbound,
            state,
            anon_override,
            DnsMatchMode::Normal,
        )
    }

    pub fn dns_rule_matches_mode(
        &self,
        rule: &DnsRule,
        question: &Question,
        inbound: &str,
        state: &DnsWalkState,
        anon_override: Option<Option<usize>>,
        match_mode: DnsMatchMode<'_>,
    ) -> bool {
        match rule {
            DnsRule::Default {
                conditions,
                query_dnssec,
                query_client_subnet,
                response,
                ..
            } => {
                // route/rule/rule_item_query_{dnssec,client_subnet}.go
                // These are AND conditions, evaluated before rule inversion.
                if (*query_dnssec && !state.query.dnssec)
                    || (!query_client_subnet.is_empty()
                        && !state.query.subnet.is_some_and(|subnet| {
                            query_client_subnet.iter().any(|rule| rule.contains(subnet))
                        }))
                {
                    return conditions.invert;
                }
                // route/rule/rule_dns.go matchForMatch: a
                // match_response rule matches against its bound
                // evaluated response; a missing/failed response
                // matches only under invert.
                let bound = if matches!(match_mode, DnsMatchMode::Normal) && response.is_enabled() {
                    let resp = match response.tag() {
                        Some(tag) => state
                            .named_ids
                            .get(tag)
                            .copied()
                            .and_then(|id| state.entry_response(Some(id))),
                        None => state.entry_response(anon_override.unwrap_or(state.anon_id)),
                    };
                    match resp {
                        Some(resp) => Some(resp),
                        None => return conditions.invert,
                    }
                } else {
                    None
                };
                // Address conditions read the bound response's
                // addresses (adapter.DNSResponseAddresses:
                // NOERROR answers only, HTTPS hints included);
                // unbound rules keep the legacy anonymous
                // response as the address source.
                let address_source = match match_mode {
                    DnsMatchMode::AddressLimit(resp) => Some(resp),
                    DnsMatchMode::LegacyPreMatch => None,
                    DnsMatchMode::Normal => bound
                        .or_else(|| state.entry_response(anon_override.unwrap_or(state.anon_id))),
                };
                let response_ips: Vec<IpAddr> = match address_source {
                    Some(resp) if resp.rcode() == 0 => {
                        resp.answers.iter().flat_map(record_addresses).collect()
                    }
                    _ => Vec::new(),
                };
                // route/process_cache.go: owner lookup needs the inbound socket
                // tuple. The DNS question is not a socket destination. Passing
                // its name as one can synchronously re-enter DNS on Android.
                let flow = state.flow.as_deref();
                let mut target = Target {
                    host: flow.map(|f| f.host.clone()).unwrap_or_default(),
                    port: flow.map_or(0, |f| f.port),
                    network: flow.map(|f| f.network.clone()).unwrap_or_default(),
                    inbound: inbound.to_string(),
                    meta: flow.map(|f| f.meta.clone()).unwrap_or_default(),
                };
                target.meta.preferred_by_dns_context = true;
                let mut target = self.ctx().with_host_environment(&target);
                // dns/router.go Exchange: rule matching still sees the question
                // and no destination port, including for address-limit checks.
                target.host = question.name.trim_end_matches('.').to_string();
                target.port = 0;
                target.meta.sniffed_domain = None;
                target.meta.original_ip_version = match question.qtype {
                    TYPE_A => Some(4),
                    TYPE_AAAA => Some(6),
                    _ => None,
                };
                target.meta.query_type = Some(question.qtype);
                target.meta.response_ips = response_ips;
                match match_mode {
                    DnsMatchMode::LegacyPreMatch => {
                        target.meta.ignore_destination_ip_cidr = true;
                    }
                    DnsMatchMode::AddressLimit(_) => {
                        target.meta.destination_ip_or_domain = true;
                        target.meta.ip_accept_any = response.ip_accept_any;
                    }
                    DnsMatchMode::Normal => {}
                }
                // The shared matcher already applies invert. Undo it before
                // combining response predicates, then invert the whole rule.
                // This keeps even large inverted lists borrowed.
                let mut matched =
                    self.conditions_match(conditions, &target, false) ^ conditions.invert;
                if let Some(resp) = bound {
                    if response.ip_accept_any {
                        matched &= !target.meta.response_ips.is_empty();
                    }
                    if let Some(rcode) = response.response_rcode {
                        matched &= i64::from(resp.rcode()) == rcode;
                    }
                    for (expected, records) in [
                        (&response.response_answer, &resp.answers),
                        (&response.response_ns, &resp.authority),
                        (&response.response_extra, &resp.additional),
                    ] {
                        if !expected.is_empty() {
                            matched &= expected.iter().any(|line| {
                                parse_record_line(line, &question.name).is_ok_and(|want| {
                                    records.iter().any(|record| record_duplicate(&want, record))
                                })
                            });
                        }
                    }
                }
                matched ^ conditions.invert
            }
            DnsRule::Logical {
                mode,
                rules,
                invert,
                ..
            } => {
                let matched = if mode == "and" {
                    rules.iter().all(|r| {
                        self.dns_rule_matches_mode(
                            r,
                            question,
                            inbound,
                            state,
                            anon_override,
                            match_mode,
                        )
                    })
                } else {
                    rules.iter().any(|r| {
                        self.dns_rule_matches_mode(
                            r,
                            question,
                            inbound,
                            state,
                            anon_override,
                            match_mode,
                        )
                    })
                };
                matched ^ invert
            }
        }
    }
}
