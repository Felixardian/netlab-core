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
    pub(crate) fn validate_dns_startup(&self) -> Result<(), CoreError> {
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
        // ip_version/query_type. Warnings only fire when
        // legacy mode is off (validateLegacyDNSModeDisabledRules).
        fn rule_flags(rule: &DnsRule, disabled: &mut bool, needed: &mut bool) {
            match rule.action() {
                DnsAction::Evaluate { .. } | DnsAction::Respond => *disabled = true,
                DnsAction::Route { options, .. } | DnsAction::RouteOptions { options }
                    if options.strategy.is_some() =>
                {
                    *needed = true;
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
                }
                DnsRule::Logical { rules, .. } => {
                    for sub in rules {
                        rule_flags(sub, disabled, needed);
                    }
                }
            }
        }
        let (mut disabled, mut needed) = (false, false);
        for rule in &self.options.dns.rules {
            rule_flags(rule, &mut disabled, &mut needed);
        }
        if needed && !disabled {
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
}
