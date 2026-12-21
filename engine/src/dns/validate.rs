// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Startup-stage DNS validation (dns/transport_manager.go
    /// Create + dns/router.go buildRules): fakeip default /
    /// multiplicity errors and the non-legacy rule warnings
    /// (speculative without a preceding race, overwritten
    /// anonymous evaluate, unreferenced evaluate tag) surface
    /// here, not at parse time.
    pub fn validate_dns_startup(&self) -> Result<(), CoreError> {
        let servers = &self.options.dns.servers;
        if servers
            .iter()
            .filter(|s| matches!(s.kind, DnsServerKind::FakeIp { .. }))
            .count()
            > 1
        {
            return Err(msg("multiple fakeip server are not supported"));
        }
        let default_server = match &self.options.dns.final_server {
            Some(final_tag) => servers.iter().find(|s| &s.tag == final_tag),
            None => servers.first(),
        };
        if let Some(server) = default_server {
            if matches!(server.kind, DnsServerKind::FakeIp { .. }) {
                return Err(msg("default server cannot be fakeip"));
            }
        }
        // Legacy mode (resolveLegacyDNSMode): needed by legacy
        // address filters / action strategy, disabled by
        // evaluate/respond/match_response/response fields/
        // ip_version/query_type/race/speculative/
        // disable_optimistic_cache. Warnings only fire when
        // legacy mode is off (validateLegacyDNSModeDisabledRules).
        if self.legacy_dns_mode() {
            return Ok(());
        }
        let mut seen_race = false;
        let mut last_anonymous: Option<usize> = None;
        let mut anonymous_read = false;
        let mut defined_tags: Vec<String> = Vec::new();
        let mut referenced_tags: Vec<String> = Vec::new();
        for (i, rule) in self.options.dns.rules.iter().enumerate() {
            let speculative = matches!(
                rule.action(),
                DnsAction::Route {
                    speculative: true,
                    ..
                } | DnsAction::Evaluate {
                    speculative: true,
                    ..
                }
            );
            if speculative && !seen_race {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "dns",
                    format!(
                        "dns rule[{i}]: `speculative` has no effect without a preceding `race` rule"
                    ),
                );
            }
            if rule.race() {
                seen_race = true;
            }
            if rule.match_response_anonymous() {
                anonymous_read = true;
            }
            for tag in rule.match_response_tags() {
                if !referenced_tags.contains(&tag) {
                    referenced_tags.push(tag);
                }
            }
            if let DnsAction::Evaluate { tag, .. } = rule.action() {
                match tag {
                    None => {
                        if let Some(last) = last_anonymous {
                            if !anonymous_read {
                                self.log_tagged(
                                    common::LogLevel::Warn,
                                    "dns",
                                    format!(
                                        "dns rule[{last}]: evaluated response is overwritten by dns rule[{i}] before any use"
                                    ),
                                );
                            }
                        }
                        last_anonymous = Some(i);
                        anonymous_read = false;
                    }
                    Some(tag) => {
                        if !defined_tags.contains(tag) {
                            defined_tags.push(tag.clone());
                        }
                    }
                }
            }
        }
        for tag in &defined_tags {
            if !referenced_tags.contains(tag) {
                self.log_tagged(
                    common::LogLevel::Warn,
                    "dns",
                    format!("evaluate tag is never referenced: {tag}"),
                );
            }
        }
        Ok(())
    }

    /// dns/router.go resolveLegacyDNSMode: legacy mode is
    /// on when some rule needs it (legacy address filter:
    /// ip_cidr/ip_is_private/ip_accept_any without
    /// match_response, rule_set with destination ip_cidr
    /// rules, or a rule-action strategy) and none disables
    /// it (evaluate/respond/match_response/response
    /// fields/ip_version/query_type, rule_set query_type
    /// rules, race, speculative, disable_optimistic_cache).
    pub(crate) fn legacy_dns_mode(&self) -> bool {
        fn flags(engine: &Engine, rule: &DnsRule, disabled: &mut bool, needed: &mut bool) {
            if rule.race() {
                *disabled = true;
            }
            match rule.action() {
                DnsAction::Evaluate {
                    speculative,
                    options,
                    ..
                } => {
                    *disabled = true;
                    if *speculative || options.disable_optimistic_cache {
                        *disabled = true;
                    }
                    if options.strategy.is_some() {
                        *needed = true;
                    }
                }
                DnsAction::Respond => *disabled = true,
                DnsAction::Route {
                    speculative,
                    options,
                    ..
                } => {
                    if *speculative || options.disable_optimistic_cache {
                        *disabled = true;
                    }
                    if options.strategy.is_some() {
                        *needed = true;
                    }
                }
                DnsAction::RouteOptions { options } => {
                    if options.disable_optimistic_cache {
                        *disabled = true;
                    }
                    if options.strategy.is_some() {
                        *needed = true;
                    }
                }
                _ => {}
            }
            match rule {
                DnsRule::Default {
                    conditions,
                    response,
                    ..
                } => {
                    if response.is_enabled()
                        || response.has_response_fields()
                        || conditions.ip_version.is_some()
                        || !conditions.query_type.is_empty()
                    {
                        *disabled = true;
                    }
                    if !response.is_enabled()
                        && (!conditions.ip_cidr.is_empty()
                            || conditions.ip_is_private
                            || response.ip_accept_any)
                    {
                        *needed = true;
                    }
                    for tag in &conditions.rule_set {
                        if engine.rule_set_contains(tag, false) {
                            *disabled = true;
                        }
                        if !conditions.rule_set_ip_cidr_match_source
                            && engine.rule_set_contains(tag, true)
                        {
                            *needed = true;
                        }
                    }
                }
                DnsRule::Logical { rules, .. } => {
                    for sub in rules {
                        flags(engine, sub, disabled, needed);
                    }
                }
            }
        }
        let (mut disabled, mut needed) = (false, false);
        for rule in &self.options.dns.rules {
            flags(self, rule, &mut disabled, &mut needed);
        }
        needed && !disabled
    }

    /// route/rule/rule_dns.go WithAddressLimit: the rule
    /// carries destination IP items (ip_cidr /
    /// ip_is_private / ip_accept_any) or a rule-set with
    /// destination ip_cidr rules (not match_source), so in
    /// legacy mode its response is checked and a rejection
    /// continues the walk (addressLimitResponseCheck).
    pub(crate) fn dns_rule_with_address_limit(&self, rule: &DnsRule) -> bool {
        match rule {
            DnsRule::Default {
                conditions,
                response,
                ..
            } => {
                !conditions.ip_cidr.is_empty()
                    || conditions.ip_is_private
                    || response.ip_accept_any
                    || (!conditions.rule_set_ip_cidr_match_source
                        && conditions
                            .rule_set
                            .iter()
                            .any(|tag| self.rule_set_contains(tag, true)))
            }
            DnsRule::Logical { rules, .. } => rules
                .iter()
                .any(|sub| self.dns_rule_with_address_limit(sub)),
        }
    }
}
