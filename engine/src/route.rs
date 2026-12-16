//! Route evaluation (official: `route/route.go` first-match then
//! final then first outbound; `route/rule/rule_default.go` /
//! `rule_abstract.go` logical rules; SBR `pass` continues;
//! non-terminal sniff/route-options actions keep matching).

use crate::Engine;
use adapter::{RouteDecision, RoutePlan, SniffRequest};
use common::{msg, CoreError, Target};
use option::{OutboundKind, Rule, RuleAction};

impl Engine {
    pub(crate) fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        Ok(self
            .route_plan(target, 0, false)?
            .decision
            .expect("terminal plan"))
    }

    /// Walk rules from `from_index`. Sniff/route-options are
    /// non-terminal: route-options records the override and
    /// matching continues; sniff returns a pending request when
    /// `allow_sniff` (the inbound peeks and re-walks after it),
    /// otherwise it is skipped (already sniffed / no stream).
    pub(crate) fn route_plan(
        &self,
        target: &Target,
        from_index: usize,
        allow_sniff: bool,
    ) -> Result<RoutePlan, CoreError> {
        let target = self.with_host_environment(target);
        let mut plan = RoutePlan {
            decision: None,
            override_address: None,
            override_port: 0,
            sniff: None,
        };
        for (index, rule) in self.options.route.rules.iter().enumerate().skip(from_index) {
            if !self.rule_matches(rule, &target) {
                continue;
            }
            match rule.action() {
                RuleAction::Reject => {
                    plan.decision = Some(RouteDecision::Reject);
                    return Ok(plan);
                }
                RuleAction::HijackDns => {
                    plan.decision = Some(RouteDecision::HijackDns);
                    return Ok(plan);
                }
                RuleAction::RouteOptions {
                    override_address,
                    override_port,
                } => {
                    if override_address.is_some() {
                        plan.override_address = override_address.clone();
                    }
                    if *override_port != 0 {
                        plan.override_port = *override_port;
                    }
                }
                RuleAction::Sniff { sniffers, timeout } => {
                    // route/route.go actionSniff: server-first
                    // ports and already-sniffed connections skip.
                    if allow_sniff
                        && target.meta.protocol.is_none()
                        && !matches!(target.port, 25 | 465 | 587 | 143 | 993 | 110 | 995)
                    {
                        plan.sniff = Some(SniffRequest {
                            rule_index: index,
                            sniffers: sniffers.clone(),
                            timeout: timeout
                                .as_deref()
                                .and_then(option::parse_duration)
                                .filter(|d| !d.is_zero())
                                .unwrap_or(std::time::Duration::from_millis(300)),
                        });
                        return Ok(plan);
                    }
                }
                RuleAction::Route {
                    outbound,
                    override_address,
                    override_port,
                } => {
                    let leaf = self.resolve_group_network(outbound, 0, &target.network)?;
                    if matches!(self.kind_clone(&leaf), Some(OutboundKind::Pass)) {
                        continue;
                    }
                    if override_address.is_some() {
                        plan.override_address = override_address.clone();
                    }
                    if *override_port != 0 {
                        plan.override_port = *override_port;
                    }
                    plan.decision = Some(RouteDecision::Outbound(leaf));
                    return Ok(plan);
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
        plan.decision = Some(RouteDecision::Outbound(self.resolve_group_network(
            &final_tag,
            0,
            &target.network,
        )?));
        Ok(plan)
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
