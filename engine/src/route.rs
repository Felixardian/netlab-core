//! Route evaluation (official: `route/route.go` first-match then
//! final then first outbound; `route/rule/rule_default.go` /
//! `rule_abstract.go` logical rules; SBR `pass` continues;
//! non-terminal sniff/route-options actions keep matching).

use crate::Engine;
use adapter::{ResolveRequest, RouteDecision, RoutePlan, SniffRequest};
use common::{msg, CoreError, Target};
use option::{OutboundKind, Rule, RuleAction};

impl Engine {
    pub(crate) fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        self.route_plan(target, 0, false)?
            .decision
            .ok_or_else(|| msg("route: no terminal decision"))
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
        // FakeIP destinations route by their reverse domain
        // (route/route.go metadata rewrite), including sync
        // callers like the tun JudgeFlow reject/hijack
        // pre-check, which otherwise matched ip_cidr rules
        // against the fake address instead of domain rules.
        let mut owned;
        let target = match target
            .host
            .parse::<std::net::IpAddr>()
            .ok()
            .and_then(|ip| self.dns_state.fakeip_reverse(ip))
        {
            Some(domain) => {
                owned = target.clone();
                owned.host = domain;
                &owned
            }
            None => target,
        };
        let target = self.with_host_environment(target);
        let mut plan = RoutePlan {
            decision: None,
            override_address: None,
            override_port: 0,
            sniff: None,
            resolve: None,
        };
        for (index, rule) in self.options.route.rules.iter().enumerate().skip(from_index) {
            if !self.rule_matches(rule, &target) {
                continue;
            }
            match rule.action() {
                RuleAction::Reject { method, no_drop } => {
                    let method = self.reject_effective_method("route", index, *method, *no_drop);
                    plan.decision = Some(RouteDecision::Reject {
                        method,
                        no_drop: *no_drop,
                    });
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
                RuleAction::Resolve {
                    server,
                    timeout,
                    strategy,
                    match_only,
                    ..
                } => {
                    // route/rule/rule_action.go RouteActionResolve:
                    // non-terminal; async caller resolves then
                    // re-walks. Sync walks (allow_sniff=false)
                    // skip it, as with sniff.
                    if allow_sniff
                        && target.host.parse::<std::net::IpAddr>().is_err()
                        && !target.meta.resolved_rules.contains(&index)
                    {
                        plan.resolve = Some(ResolveRequest {
                            rule_index: index,
                            server: server.clone(),
                            timeout: timeout
                                .as_deref()
                                .and_then(option::parse_duration)
                                .filter(|d| !d.is_zero())
                                .unwrap_or_else(|| self.dns_timeout()),
                            strategy: strategy.clone(),
                            match_only: *match_only,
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

    /// Execute a pending resolve action on `target`
    /// (RouteActionResolve.Apply): match_only fills CacheIPs
    /// (response_ips) only; otherwise resolved addresses also
    /// become DestinationAddresses (destination_ips).
    pub(crate) async fn apply_resolve(
        self: &std::sync::Arc<Self>,
        target: &mut Target,
        req: &ResolveRequest,
    ) -> Result<(), CoreError> {
        let ips = tokio::time::timeout(
            req.timeout,
            self.resolve_domain(
                &target.host,
                req.server.as_deref(),
                req.strategy.as_deref(),
                &target.inbound,
                true,
            ),
        )
        .await
        .map_err(|_| msg(format!("resolve {}: timeout", target.host)))??;
        target.meta.response_ips = ips.clone();
        if !req.match_only {
            target.meta.destination_ips = ips;
        }
        target.meta.resolved_rules.push(req.rule_index);
        Ok(())
    }

    /// Async route walk honoring resolve actions (dial paths).
    pub(crate) async fn route_async(
        self: &std::sync::Arc<Self>,
        target: &mut Target,
    ) -> Result<RoutePlan, CoreError> {
        let mut from = 0usize;
        let mut override_address: Option<String> = None;
        let mut override_port = 0u16;
        loop {
            let mut plan = self.route_plan(target, from, true)?;
            if plan.override_address.is_some() {
                override_address = plan.override_address.clone();
            }
            if plan.override_port != 0 {
                override_port = plan.override_port;
            }
            if let Some(req) = &plan.resolve {
                let req = req.clone();
                self.apply_resolve(target, &req).await?;
                from = req.rule_index + 1;
                continue;
            }
            if let Some(sniff) = &plan.sniff {
                // No stream to sniff on this path (UDP associate /
                // packet dial, or TCP dial after inbound sniffing):
                // skip the sniff action and keep matching instead
                // of returning a non-terminal plan to callers.
                from = sniff.rule_index + 1;
                continue;
            }
            if plan.decision.is_none() {
                return Err(msg("route: no terminal decision"));
            }
            if plan.override_address.is_none() {
                plan.override_address = override_address;
            }
            if plan.override_port == 0 {
                plan.override_port = override_port;
            }
            return Ok(plan);
        }
    }

    /// Reject flood protection (route/rule/rule_action.go
    /// RuleActionReject.Error, dns/router.go): without `no_drop`,
    /// the 51st trigger within 30s and later ones are overwritten
    /// to `drop` until the window drains. Counted per rule.
    pub(crate) fn reject_effective_method(
        &self,
        kind: &'static str,
        rule_index: usize,
        method: option::RejectMethod,
        no_drop: bool,
    ) -> option::RejectMethod {
        if no_drop || method == option::RejectMethod::Drop {
            return method;
        }
        let now = std::time::Instant::now();
        let mut triggers = self.reject_triggers.lock().unwrap();
        let window = triggers.entry((kind, rule_index)).or_default();
        while window
            .front()
            .is_some_and(|at| now.duration_since(*at) > std::time::Duration::from_secs(30))
        {
            window.pop_front();
        }
        window.push_back(now);
        if window.len() > 50 {
            option::RejectMethod::Drop
        } else {
            method
        }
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

#[cfg(test)]
mod tests {
    use crate::Engine;
    use option::RejectMethod;
    use std::sync::Arc;

    #[test]
    fn route_async_sniff_rule_udp_no_panic() {
        // UDP associate with a leading sniff rule used to return a
        // non-terminal plan and panic on expect("terminal plan").
        let engine = Arc::new(Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                    "route":{"rules":[{"action":"sniff"}],"final":"direct"}}"#,
            )
            .unwrap(),
        ));
        let mut target = common::Target {
            host: "8.8.8.8".into(),
            port: 53,
            network: "udp".into(),
            inbound: "mixed_in".into(),
            meta: Default::default(),
        };
        let plan = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(engine.route_async(&mut target))
            .unwrap();
        assert!(matches!(
            plan.decision,
            Some(adapter::RouteDecision::Outbound(ref tag)) if tag == "direct"
        ));
    }

    #[test]
    fn reject_flood_overwrites_to_drop_after_50() {
        let engine = Engine::new(
            option::parse(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap(),
        );
        for _ in 0..50 {
            assert_eq!(
                engine.reject_effective_method("route", 0, RejectMethod::Default, false),
                RejectMethod::Default
            );
        }
        assert_eq!(
            engine.reject_effective_method("route", 0, RejectMethod::Default, false),
            RejectMethod::Drop
        );
        assert_eq!(
            engine.reject_effective_method("route", 0, RejectMethod::Reply, false),
            RejectMethod::Drop
        );
        // Other rules and the DNS side count separately; no_drop
        // and explicit drop are never overwritten.
        assert_eq!(
            engine.reject_effective_method("route", 1, RejectMethod::Default, false),
            RejectMethod::Default
        );
        assert_eq!(
            engine.reject_effective_method("dns", 0, RejectMethod::Default, false),
            RejectMethod::Default
        );
        for _ in 0..60 {
            assert_eq!(
                engine.reject_effective_method("route", 2, RejectMethod::Default, true),
                RejectMethod::Default
            );
        }
        assert_eq!(
            engine.reject_effective_method("route", 0, RejectMethod::Drop, false),
            RejectMethod::Drop
        );
    }
}
