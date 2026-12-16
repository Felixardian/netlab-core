use crate::Engine;
use adapter::RouteDecision;
use common::{msg, CoreError, Target};
use option::{parse_cidr, OutboundKind, Rule, RuleAction};
use std::net::IpAddr;

impl Engine {
    pub(crate) fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        for rule in &self.options.route.rules {
            if !rule_matches(rule, target) {
                continue;
            }
            match &rule.action {
                RuleAction::Reject => return Ok(RouteDecision::Reject),
                // route/route.go: hijack-dns hands the connection to the
                // DNS router.
                RuleAction::HijackDns => return Ok(RouteDecision::HijackDns),
                RuleAction::Route { outbound } => {
                    let leaf = self.resolve_group_network(outbound, 0, &target.network)?;
                    // SBR `pass` extension: continue to next rule.
                    if matches!(self.kind_clone(&leaf), Some(OutboundKind::Pass)) {
                        continue;
                    }
                    return Ok(RouteDecision::Outbound(leaf));
                }
            }
        }
        let final_tag = self
            .options
            .route
            .final_outbound
            .clone()
            .or_else(|| self.options.outbounds.first().map(|o| o.tag.clone()))
            .or_else(|| self.options.endpoints.first().map(|e| e.tag.clone()))
            .ok_or_else(|| msg("no outbound available"))?;
        Ok(RouteDecision::Outbound(self.resolve_group_network(
            &final_tag,
            0,
            &target.network,
        )?))
    }
}

fn rule_matches(rule: &Rule, target: &Target) -> bool {
    let mut matched = true;
    if !rule.inbound.is_empty() && !rule.inbound.contains(&target.inbound) {
        matched = false;
    }
    if matched && !rule.network.is_empty() && !rule.network.contains(&target.network) {
        matched = false;
    }
    if matched && !rule.domain.is_empty() && !rule.domain.contains(&target.host) {
        matched = false;
    }
    if matched
        && !rule.domain_suffix.is_empty()
        && !rule
            .domain_suffix
            .iter()
            .any(|s| target.host == *s || target.host.ends_with(&format!(".{s}")))
    {
        matched = false;
    }
    if matched
        && !rule.domain_keyword.is_empty()
        && !rule.domain_keyword.iter().any(|k| {
            target
                .host
                .to_ascii_lowercase()
                .contains(&k.to_ascii_lowercase())
        })
    {
        matched = false;
    }
    if matched && !rule.ip_cidr.is_empty() {
        let ip: Option<IpAddr> = target.host.parse().ok();
        let hit = ip.is_some_and(|ip| {
            rule.ip_cidr.iter().any(|cidr| match parse_cidr(cidr) {
                Some((net, prefix, is_v6)) => {
                    let (addr, bits) = match ip {
                        IpAddr::V4(v4) if !is_v6 => (u32::from(v4) as u128, 32),
                        IpAddr::V6(v6) if is_v6 => (u128::from(v6), 128),
                        _ => return false,
                    };
                    if prefix == 0 {
                        return true;
                    }
                    let shift = bits - prefix;
                    (addr >> shift) == (net >> shift)
                }
                None => false,
            })
        });
        if !hit {
            matched = false;
        }
    }
    if matched && !rule.port.is_empty() && !rule.port.contains(&target.port) {
        matched = false;
    }
    matched ^ rule.invert
}
