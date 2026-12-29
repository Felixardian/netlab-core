// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
use adapter::RuleSetMetadata;

/// experimental/deprecated MessageWithLink texts for the
/// legacy DNS deprecations (deprecated in 1.14.0, removed
/// in 1.16.0). The CLI checks legacy features at run time.
/// Configuration checks and embedded callers do not run that policy.
pub const LEGACY_DNS_STRATEGY_MESSAGE: &str = "Legacy `strategy` DNS rule action option is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0, checkout documentation for migration: https://sing-box.sagernet.org/en/docs/migration/#migrate-address-filter-fields-to-response-matching";
pub const LEGACY_DNS_ADDRESS_FILTER_MESSAGE: &str = "Legacy Address Filter Fields in DNS rules is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0, checkout documentation for migration: https://sing-box.sagernet.org/en/docs/migration/#migrate-address-filter-fields-to-response-matching";
pub const LEGACY_RULE_SET_ACCEPT_EMPTY_MESSAGE: &str = "Legacy `rule_set_ip_cidr_accept_empty` DNS rule item is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0, checkout documentation for migration: https://sing-box.sagernet.org/en/docs/migration/#migrate-address-filter-fields-to-response-matching";

/// dns/router.go dnsRuleModeFlags.
#[derive(Debug, Clone, Copy, Default)]
pub struct DnsRuleModeFlags {
    pub disabled: bool,
    pub needed: bool,
    pub needed_from_strategy: bool,
}

impl DnsRuleModeFlags {
    fn merge(&mut self, other: Self) {
        self.disabled |= other.disabled;
        self.needed |= other.needed;
        self.needed_from_strategy |= other.needed_from_strategy;
    }
}

type MetadataOverride<'a> = Option<(&'a str, RuleSetMetadata)>;

/// dns/transport_dialer.go NewRemoteDialer and dns/transport_manager.go
/// sortTransports. Each remote has at most one explicit bootstrap edge.
/// Consume each edge once, without recursion on user-supplied chains.
fn validate_bootstrap(servers: &[common::DnsServer]) -> Result<(), CoreError> {
    let mut edges = HashMap::new();
    for server in servers {
        let Some(remote) = server.kind.remote_options() else {
            continue;
        };
        if let Some(tag) = remote.bootstrap_resolver().and_then(|r| r.server_tag()) {
            edges.insert(server.tag.as_str(), tag);
        } else if remote.detour.is_none() && !common::is_ip(&remote.server) {
            return Err(msg(format!(
                "dns server[{}]: missing domain resolver for domain server address",
                server.tag
            )));
        }
    }
    let mut path = HashSet::new();
    for server in servers {
        let mut tag = server.tag.as_str();
        if !edges.contains_key(tag) {
            continue;
        }
        path.clear();
        while let Some(next) = edges.remove(tag) {
            path.insert(tag);
            if path.contains(next) {
                return Err(msg(format!("circular server dependency: {tag} -> {next}")));
            }
            tag = next;
        }
    }
    Ok(())
}

impl DnsRouter {
    /// CLI-only notices from dns/router.go NewRouter and Start. Keep
    /// environment handling out of check and out of embedded clients.
    pub fn legacy_cli_features(&self) -> Result<Vec<&'static str>, CoreError> {
        let mut features = Vec::new();
        if self.options.dns.independent_cache {
            features.push("INDEPENDENT_DNS_CACHE");
        }
        let (legacy, flags) = self.resolve_legacy_dns_mode(None)?;
        if legacy
            && self
                .options
                .dns
                .rules
                .iter()
                .any(|rule| self.dns_rule_with_address_limit(rule))
        {
            features.push("LEGACY_DNS_ADDRESS_FILTER");
        }
        if legacy && flags.needed_from_strategy {
            features.push("LEGACY_DNS_RULE_STRATEGY");
        }
        Ok(features)
    }

    /// Startup-stage DNS validation (dns/router.go
    /// buildRules): resolve legacy mode exactly, validate
    /// the disabled-mode rules and action servers, plus
    /// fakeip default / multiplicity errors. Rule-set
    /// metadata is whatever is loaded by now (inline sets
    /// at construction); `finalize_dns_legacy_mode`
    /// re-resolves and freezes the mode after rule-sets
    /// start, so a remote/local set that loads later still
    /// decides the mode before inbounds serve.
    pub fn validate_dns_startup(&self) -> Result<(), CoreError> {
        let servers = &self.options.dns.servers;
        validate_bootstrap(servers)?;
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
        // local_neighbor.go buildNeighborMatchers: entries
        // must start with '.' (transport construction error
        // upstream, startup validation here).
        for server in servers {
            if let DnsServerKind::Local {
                neighbor_domain, ..
            } = &server.kind
            {
                for domain in neighbor_domain {
                    if !domain.starts_with('.') {
                        return Err(msg(format!(
                            "neighbor_domain entry must start with '.': {domain}"
                        )));
                    }
                }
            }
        }
        let (legacy, _) = self.resolve_legacy_dns_mode(None)?;
        if !legacy {
            for warning in self.validate_legacy_disabled_rules(None)? {
                self.log_tagged(common::LogLevel::Warn, "dns", warning);
            }
        }
        self.validate_dns_action_servers()
    }

    /// Freeze the legacy mode after rule-sets have started
    /// (dns/router.go Start: buildRules resolves once and
    /// `legacyDNSMode` stays fixed; later rule-set updates
    /// go through ValidateRuleSetMetadataUpdate). Errors
    /// surface exactly as in buildRules; warnings were
    /// already logged by validate_dns_startup.
    pub fn finalize_dns_legacy_mode(&self) -> Result<(), CoreError> {
        let (legacy, _) = self.resolve_legacy_dns_mode(None)?;
        if !legacy {
            self.validate_legacy_disabled_rules(None)?;
        }
        self.validate_dns_action_servers()?;
        *self.dns_state.legacy_mode.lock().unwrap() = Some(legacy);
        Ok(())
    }

    /// dns/router.go resolveLegacyDNSMode.
    pub fn resolve_legacy_dns_mode(
        &self,
        overrides: MetadataOverride<'_>,
    ) -> Result<(bool, DnsRuleModeFlags), CoreError> {
        let mut flags = DnsRuleModeFlags::default();
        for (i, rule) in self.options.dns.rules.iter().enumerate() {
            let rule_flags = self
                .dns_rule_mode_flags(rule, overrides)
                .map_err(|e| msg(format!("dns rule[{i}]: {e}")))?;
            flags.merge(rule_flags);
        }
        if flags.disabled && flags.needed_from_strategy {
            return Err(msg(LEGACY_DNS_STRATEGY_MESSAGE));
        }
        if flags.disabled {
            return Ok((false, flags));
        }
        Ok((flags.needed, flags))
    }

    fn dns_rule_mode_flags(
        &self,
        rule: &DnsRule,
        overrides: MetadataOverride<'_>,
    ) -> Result<DnsRuleModeFlags, CoreError> {
        // dnsRuleActionDisablesLegacyDNSMode +
        // dnsRuleActionHasStrategy, shared by default and
        // logical rules. Parsed strategy normalizes
        // ""/"as_is" to None, so is_some() is exact.
        let mut flags = DnsRuleModeFlags::default();
        if rule.race() {
            flags.disabled = true;
        }
        match rule.action() {
            DnsAction::Evaluate {
                speculative,
                options,
                ..
            } => {
                flags.disabled = true;
                if *speculative || options.disable_optimistic_cache {
                    flags.disabled = true;
                }
                flags.needed_from_strategy = options.strategy.is_some();
            }
            DnsAction::Respond => flags.disabled = true,
            DnsAction::Route {
                speculative,
                options,
                ..
            } => {
                if *speculative || options.disable_optimistic_cache {
                    flags.disabled = true;
                }
                flags.needed_from_strategy = options.strategy.is_some();
            }
            DnsAction::RouteOptions { options } => {
                if options.disable_optimistic_cache {
                    flags.disabled = true;
                }
                flags.needed_from_strategy = options.strategy.is_some();
            }
            DnsAction::Reject { .. } | DnsAction::Predefined { .. } => {}
        }
        flags.needed = flags.needed_from_strategy;
        match rule {
            DnsRule::Default {
                conditions,
                response,
                ..
            } => {
                // defaultRuleDisablesLegacyDNSMode.
                if response.is_enabled()
                    || response.has_response_fields()
                    || conditions.ip_version.is_some()
                    || !conditions.query_type.is_empty()
                {
                    flags.disabled = true;
                }
                // defaultRuleNeedsLegacyDNSModeFromAddressFilter:
                // accept-empty needs legacy regardless of
                // match_response; the address fields only
                // without it.
                if conditions.rule_set_ip_cidr_accept_empty
                    || (!response.is_enabled()
                        && (response.ip_accept_any
                            || !conditions.ip_cidr.is_empty()
                            || conditions.ip_is_private))
                {
                    flags.needed = true;
                }
                for tag in &conditions.rule_set {
                    let metadata = self.lookup_rule_set_metadata(tag, overrides)?;
                    if metadata.contains_dns_query_type {
                        flags.disabled = true;
                    }
                    if !conditions.rule_set_ip_cidr_match_source && metadata.contains_ip_cidr {
                        flags.needed = true;
                    }
                }
            }
            DnsRule::Logical { rules, .. } => {
                for (i, sub) in rules.iter().enumerate() {
                    let sub_flags = self
                        .dns_rule_mode_flags(sub, overrides)
                        .map_err(|e| msg(format!("sub rule[{i}]: {e}")))?;
                    flags.merge(sub_flags);
                }
            }
        }
        Ok(flags)
    }

    fn lookup_rule_set_metadata(
        &self,
        tag: &str,
        overrides: MetadataOverride<'_>,
    ) -> Result<RuleSetMetadata, CoreError> {
        if let Some((override_tag, metadata)) = overrides {
            if override_tag == tag {
                return Ok(metadata);
            }
        }
        self.ctx()
            .rule_set_metadata(tag)
            .ok_or_else(|| msg(format!("rule-set not found: {tag}")))
    }

    /// dns/router.go validateLegacyDNSModeDisabledRules:
    /// tree validation, then the top-level evaluate
    /// sequence checks. Returns warnings to log.
    pub fn validate_legacy_disabled_rules(
        &self,
        overrides: MetadataOverride<'_>,
    ) -> Result<Vec<String>, CoreError> {
        let mut warnings = Vec::new();
        let mut seen_anonymous_evaluate = false;
        let mut seen_race = false;
        let mut defined_tags: Vec<String> = Vec::new();
        let mut referenced_tags: Vec<String> = Vec::new();
        let mut last_anonymous_evaluate: Option<usize> = None;
        let mut anonymous_read_since_last = false;
        for (i, rule) in self.options.dns.rules.iter().enumerate() {
            let use_ = self
                .validate_legacy_disabled_rule_tree(rule, overrides)
                .map_err(|e| msg(format!("validate dns rule[{i}]: {e}")))?;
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
                warnings.push(format!(
                    "dns rule[{i}]: `speculative` has no effect without a preceding `race` rule"
                ));
            }
            if rule.race() {
                seen_race = true;
            }
            if use_.needs_anonymous {
                if !seen_anonymous_evaluate {
                    if !defined_tags.is_empty() {
                        return Err(msg(format!(
                            "dns rule[{i}]: response-based matching requires a preceding evaluate action without `tag`; use `match_response` with an evaluate tag to reference a tagged result"
                        )));
                    }
                    return Err(msg(format!(
                        "dns rule[{i}]: response-based matching requires a preceding evaluate action"
                    )));
                }
                anonymous_read_since_last = true;
            }
            for tag in &use_.referenced_tags {
                if !defined_tags.contains(tag) {
                    return Err(msg(format!("dns rule[{i}]: undefined evaluate tag: {tag}")));
                }
                if !referenced_tags.contains(tag) {
                    referenced_tags.push(tag.clone());
                }
            }
            if let DnsAction::Evaluate { tag, .. } = rule.action() {
                match tag {
                    None => {
                        if let Some(last) = last_anonymous_evaluate {
                            if !anonymous_read_since_last {
                                warnings.push(format!(
                                    "dns rule[{last}]: evaluated response is overwritten by dns rule[{i}] before any use"
                                ));
                            }
                        }
                        seen_anonymous_evaluate = true;
                        last_anonymous_evaluate = Some(i);
                        anonymous_read_since_last = false;
                    }
                    Some(tag) => {
                        if defined_tags.contains(tag) {
                            return Err(msg(format!(
                                "dns rule[{i}]: duplicate evaluate tag: {tag}"
                            )));
                        }
                        defined_tags.push(tag.clone());
                    }
                }
            }
        }
        for tag in &defined_tags {
            if !referenced_tags.contains(tag) {
                warnings.push(format!("evaluate tag is never referenced: {tag}"));
            }
        }
        Ok(warnings)
    }

    fn validate_legacy_disabled_rule_tree(
        &self,
        rule: &DnsRule,
        overrides: MetadataOverride<'_>,
    ) -> Result<DnsRuleResponseUse, CoreError> {
        match rule {
            DnsRule::Default {
                conditions,
                response,
                ..
            } => {
                // validateLegacyDNSModeDisabledDefaultRule.
                if (response.has_response_fields()
                    || !conditions.ip_cidr.is_empty()
                    || conditions.ip_is_private
                    || response.ip_accept_any)
                    && !response.is_enabled()
                {
                    return Err(msg(
                        "Response Match Fields (ip_cidr, ip_is_private, ip_accept_any, response_rcode, response_answer, response_ns, response_extra) require match_response to be enabled",
                    ));
                }
                if !response.is_enabled() {
                    for tag in &conditions.rule_set {
                        let metadata = self.lookup_rule_set_metadata(tag, overrides)?;
                        if metadata.contains_ip_cidr && !metadata.contains_non_ip_cidr {
                            return Err(msg(LEGACY_DNS_ADDRESS_FILTER_MESSAGE));
                        }
                    }
                }
                if conditions.rule_set_ip_cidr_accept_empty {
                    return Err(msg(LEGACY_RULE_SET_ACCEPT_EMPTY_MESSAGE));
                }
                let mut use_ = DnsRuleResponseUse::default();
                if response.is_enabled() {
                    match response.tag() {
                        Some(tag) => use_.referenced_tags.push(tag.to_string()),
                        None => use_.needs_anonymous = true,
                    }
                }
                if matches!(rule.action(), DnsAction::Respond) && response.tag().is_none() {
                    use_.needs_anonymous = true;
                }
                Ok(use_)
            }
            DnsRule::Logical { rules, .. } => {
                let mut use_ = DnsRuleResponseUse::default();
                for (i, sub) in rules.iter().enumerate() {
                    let sub_use = self
                        .validate_legacy_disabled_rule_tree(sub, overrides)
                        .map_err(|e| msg(format!("sub rule[{i}]: {e}")))?;
                    use_.needs_anonymous |= sub_use.needs_anonymous;
                    use_.referenced_tags.extend(sub_use.referenced_tags);
                }
                if matches!(rule.action(), DnsAction::Respond) {
                    if !use_.referenced_tags.is_empty() {
                        return Err(msg(
                            "respond on a logical rule cannot bind a `match_response` tag from its sub rules; use a non-logical rule",
                        ));
                    }
                    use_.needs_anonymous = true;
                }
                Ok(use_)
            }
        }
    }

    /// dns/router.go validateRuleActionServers (top-level
    /// rules only; nested rules carry no action).
    fn validate_dns_action_servers(&self) -> Result<(), CoreError> {
        for (i, rule) in self.options.dns.rules.iter().enumerate() {
            let (server, evaluate) = match rule.action() {
                DnsAction::Route { server, .. } => (server, false),
                DnsAction::Evaluate { server, .. } => (server, true),
                _ => continue,
            };
            let Some(server) = server else { continue };
            let Some(found) = self.options.dns.servers.iter().find(|s| &s.tag == server) else {
                return Err(msg(format!("dns rule[{i}]: server not found: {server}")));
            };
            if evaluate && matches!(found.kind, DnsServerKind::FakeIp { .. }) {
                return Err(msg(format!(
                    "dns rule[{i}]: evaluate action cannot use fakeip server: {server}"
                )));
            }
        }
        Ok(())
    }

    /// dns/router.go ValidateRuleSetMetadataUpdate. Before
    /// the mode is frozen (rule-sets still starting) the
    /// install is not blocked: finalize_dns_legacy_mode
    /// re-resolves with every set loaded and surfaces the
    /// exact error once, instead of whichever set happened
    /// to load first failing startup on partial metadata.
    /// After freezing, a candidate that would flip the
    /// mode is rejected and previous rules stay.
    pub fn validate_rule_set_metadata_update(
        &self,
        tag: &str,
        metadata: RuleSetMetadata,
    ) -> Result<(), CoreError> {
        if self.options.dns.rules.is_empty() {
            return Ok(());
        }
        let frozen = *self.dns_state.legacy_mode.lock().unwrap();
        let Some(legacy) = frozen else {
            return Ok(());
        };
        let overrides = Some((tag, metadata));
        let (candidate, flags) = self.resolve_legacy_dns_mode(overrides)?;
        if legacy {
            if !candidate && flags.disabled {
                self.validate_legacy_disabled_rules(overrides)?;
                return Err(msg(LEGACY_DNS_ADDRESS_FILTER_MESSAGE));
            }
            return Ok(());
        }
        if candidate {
            return Err(msg(LEGACY_DNS_ADDRESS_FILTER_MESSAGE));
        }
        self.validate_legacy_disabled_rules(overrides)?;
        Ok(())
    }

    /// Frozen legacy mode once finalized; before that (and
    /// for engines that never ran the start stages) the
    /// mode resolves dynamically from currently loaded
    /// rule-sets. A resolve error here means startup
    /// validation would have failed; exchange treats it as
    /// non-legacy rather than guessing.
    pub fn legacy_dns_mode(&self) -> bool {
        if let Some(legacy) = *self.dns_state.legacy_mode.lock().unwrap() {
            return legacy;
        }
        self.resolve_legacy_dns_mode(None)
            .map(|(legacy, _)| legacy)
            .unwrap_or(false)
    }

    /// route/rule/rule_dns.go WithAddressLimit: the rule
    /// carries destination IP items (ip_cidr /
    /// ip_is_private / ip_accept_any) or a rule-set with
    /// destination ip_cidr rules (not match_source), so in
    /// legacy mode its response is checked and a rejection
    /// continues the walk (addressLimitResponseCheck).
    /// rule_set_ip_cidr_accept_empty alone does not set it.
    pub fn dns_rule_with_address_limit(&self, rule: &DnsRule) -> bool {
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
                        && conditions.rule_set.iter().any(|tag| {
                            self.ctx()
                                .rule_set_metadata(tag)
                                .is_some_and(|metadata| metadata.contains_ip_cidr)
                        }))
            }
            DnsRule::Logical { rules, .. } => rules
                .iter()
                .any(|sub| self.dns_rule_with_address_limit(sub)),
        }
    }
}

/// dns/router.go dnsRuleResponseUse.
#[derive(Default)]
struct DnsRuleResponseUse {
    needs_anonymous: bool,
    referenced_tags: Vec<String>,
}
