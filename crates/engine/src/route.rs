//! Route evaluation (official: `route/route.go` first-match then
//! final then first outbound; `route/rule/rule_default.go` /
//! `rule_abstract.go` logical rules; SBR `pass` continues).

use crate::Engine;
use adapter::RouteDecision;
use common::{msg, CoreError, Target};
use option::{OutboundKind, Rule, RuleAction};

impl Engine {
    pub(crate) fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        let target = self.with_host_environment(target);
        for rule in &self.options.route.rules {
            if !self.rule_matches(rule, &target) {
                continue;
            }
            match rule.action() {
                RuleAction::Reject => return Ok(RouteDecision::Reject),
                RuleAction::HijackDns => return Ok(RouteDecision::HijackDns),
                RuleAction::Route { outbound } => {
                    let leaf = self.resolve_group_network(outbound, 0, &target.network)?;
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

    pub(crate) fn rule_matches(&self, rule: &Rule, target: &Target) -> bool {
        match rule {
            Rule::Default { conditions, .. } => self.conditions_match(conditions, target, false),
            Rule::Logical {
                mode,
                rules,
                invert,
                ..
            } => {
                let matched = if mode == "and" {
                    rules.iter().all(|r| self.rule_matches(r, target))
                } else {
                    rules.iter().any(|r| self.rule_matches(r, target))
                };
                matched ^ invert
            }
        }
    }
}
