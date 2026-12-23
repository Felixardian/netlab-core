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
                response,
                ..
            } => {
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
                // ip_version matches the query family
                // (metadata IPVersion from the qtype), not a
                // destination IP the DNS target does not have.
                let ip_version_ok = match conditions.ip_version {
                    Some(4) => question.qtype == TYPE_A,
                    Some(6) => question.qtype == TYPE_AAAA,
                    Some(_) => false,
                    None => true,
                };
                let mut effective = (**conditions).clone();
                effective.ip_version = None;
                // Response fields are rule items too: invert
                // negates the whole conjunction, so evaluate
                // the query conditions without it here.
                effective.invert = false;
                let mut target = Target {
                    host: question.name.trim_end_matches('.').to_string(),
                    port: 53,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                target.meta.query_type = Some(question.qtype);
                target.meta.preferred_by_dns_context = true;
                target.meta.response_ips = response_ips.clone();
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
                let target = self.ctx().with_host_environment(&target);
                let mut matched =
                    ip_version_ok && self.conditions_match(&effective, &target, false);
                if let Some(resp) = bound {
                    if response.ip_accept_any {
                        matched &= !response_ips.is_empty();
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
