//! Route evaluation (official: `route/route.go` matchRule
//! first-match, then the default outbound from
//! `adapter/outbound/manager.go` Initialize: route.final, else
//! first outbound, else an implicit direct outbound — endpoints
//! are never the implicit default; `route/rule/rule_default.go`
//! / `rule_abstract.go` logical rules and disabled state; SBR
//! `pass` continues only for a direct pass target or a selector
//! whose selected member is pass (`isPassOutbound`); non-terminal
//! sniff/sniff-override-destination/route-options/resolve and
//! outbound-less bypass actions keep matching).

use crate::manager::RouteManager;
use adapter::{ResolveRequest, RouteDecision, RoutePlan, SniffRequest};
use common::{msg, CoreError, Target};
use common::{OutboundKind, Rule, RuleAction};

impl RouteManager {
    /// Terminal route decision for a target without dialing
    /// (host/difftest surface over the same first-match walk
    /// the dial path uses, route/route.go matchRule).
    pub fn route_decision(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        self.route(target)
    }

    pub fn route(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        self.route_plan(target, 0, false)?
            .decision
            .ok_or_else(|| msg("route: no terminal decision"))
    }

    /// Walk rules from `from_index`. Sniff/route-options are
    /// non-terminal: route-options records the override and
    /// matching continues; sniff returns a pending request when
    /// `allow_sniff` (the inbound peeks and re-walks after it),
    /// otherwise it is skipped (already sniffed / no stream).
    pub fn route_plan(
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
            .and_then(|ip| self.host().fakeip_reverse(ip))
        {
            Some(domain) => {
                owned = target.clone();
                owned.host = domain;
                &owned
            }
            None => target,
        };
        // Working copy: route-options / sniff-override mutate the
        // destination for later rules (route/route.go matchRule
        // metadata), not just the final dial.
        let mut target = self.host().with_host_environment(target);
        let mut plan = RoutePlan {
            decision: None,
            override_address: None,
            override_port: 0,
            sniff: None,
            resolve: None,
            options: Default::default(),
            bypass: false,
            bypass_rule: None,
            bypass_outbound: false,
            matched_rule: None,
        };
        // Apply a matched action's route options to the plan and
        // the working destination.
        fn apply_options(
            plan: &mut RoutePlan,
            target: &mut Target,
            options: &common::RouteOptionsFields,
        ) {
            plan.options.merge(options);
            if let Some(address) = &options.override_address {
                plan.override_address = Some(address.clone());
                target.host = address.clone();
                // applyRouteOptionsOverride: an override
                // address drops resolved destination
                // addresses (and the route-only flag).
                target.meta.destination_ips.clear();
                target.meta.route_only_destination_ips.clear();
            }
            if options.override_port != 0 {
                plan.override_port = options.override_port;
                target.port = options.override_port;
            }
        }
        for (index, rule) in self.options.route.rules.iter().enumerate().skip(from_index) {
            // route/rule/rule_abstract.go Disabled (clash API
            // PUT /rules/{uuid} toggles it).
            if self.rule_disabled(index) {
                continue;
            }
            if !self.rule_matches(rule, &target) {
                continue;
            }
            match rule.action() {
                RuleAction::Reject { method, no_drop } => {
                    let method = self.reject_effective_method("route", index, *method, *no_drop);
                    plan.matched_rule = Some(index);
                    plan.decision = Some(RouteDecision::Reject {
                        method,
                        no_drop: *no_drop,
                    });
                    return Ok(plan);
                }
                RuleAction::HijackDns => {
                    plan.matched_rule = Some(index);
                    plan.decision = Some(RouteDecision::HijackDns);
                    return Ok(plan);
                }
                RuleAction::RouteOptions { options } => {
                    apply_options(&mut plan, &mut target, options);
                }
                RuleAction::SniffOverrideDestination => {
                    // route/route.go actionSniffOverrideDestination:
                    // only an IP destination with a valid sniffed
                    // domain is overridden.
                    if target.host.parse::<std::net::IpAddr>().is_ok() {
                        if let Some(domain) = target.meta.sniffed_domain.clone() {
                            if is_domain_name(&domain) {
                                plan.override_address = Some(domain.clone());
                                plan.options.override_address = Some(domain.clone());
                                target.host = domain;
                            }
                        }
                    }
                }
                RuleAction::Bypass { outbound, options } => match outbound {
                    // matchRule: outbound-less bypass continues
                    // matching and does not apply its options
                    // (only TUN pre-match returns PreMatchBypass).
                    None => {
                        plan.bypass = true;
                        if plan.bypass_rule.is_none() {
                            plan.bypass_rule = Some(index);
                        }
                    }
                    Some(outbound) => {
                        apply_options(&mut plan, &mut target, options);
                        let leaf = self
                            .host()
                            .resolve_group_network(outbound, &target.network)?;
                        plan.matched_rule = Some(index);
                        plan.bypass_outbound = true;
                        plan.decision = Some(RouteDecision::Outbound(leaf));
                        return Ok(plan);
                    }
                },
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
                                .and_then(common::parse_duration)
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
                    route_only,
                    disable_cache,
                    disable_optimistic_cache,
                    rewrite_ttl,
                    client_subnet,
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
                                .and_then(common::parse_duration)
                                .filter(|d| !d.is_zero())
                                .unwrap_or_else(|| self.host().dns_timeout()),
                            strategy: strategy.clone(),
                            route_only: *route_only,
                            disable_cache: *disable_cache,
                            disable_optimistic_cache: *disable_optimistic_cache,
                            rewrite_ttl: *rewrite_ttl,
                            client_subnet: client_subnet.clone(),
                        });
                        return Ok(plan);
                    }
                }
                RuleAction::Route { outbound, options } => {
                    // route/route.go isPassOutbound: only a direct
                    // pass target, or a selector whose selected
                    // member is pass, continues matching — and
                    // checking must not consume a urltest/
                    // loadbalance selection.
                    if self.is_pass_outbound(outbound) {
                        continue;
                    }
                    apply_options(&mut plan, &mut target, options);
                    let leaf = self
                        .host()
                        .resolve_group_network(outbound, &target.network)?;
                    plan.matched_rule = Some(index);
                    plan.decision = Some(RouteDecision::Outbound(leaf));
                    return Ok(plan);
                }
            }
        }
        let final_tag = self.default_outbound_tag();
        plan.decision = Some(RouteDecision::Outbound(
            self.host()
                .resolve_group_network(&final_tag, &target.network)?,
        ));
        Ok(plan)
    }

    /// Default outbound (adapter/outbound/manager.go Initialize):
    /// route.final if set (outbound or endpoint), else the first
    /// outbound, else the implicit direct outbound (tag
    /// "direct", synthesized in kind_clone). Endpoints are never
    /// picked implicitly.
    pub fn default_outbound_tag(&self) -> String {
        if let Some(final_tag) = &self.options.route.final_outbound {
            return final_tag.clone();
        }
        if let Some(first) = self.options.outbounds.first() {
            return first.tag.clone();
        }
        "direct".to_string()
    }

    /// route/route.go isPassOutbound: pass applies to a direct
    /// route target or the selected member of one selector,
    /// without consuming dynamic (urltest/loadbalance) selection.
    /// Selector selection mirrors resolve_group_network (explicit
    /// selection, then default, then first member) but records no
    /// group chain and picks nothing.
    pub fn is_pass_outbound(&self, tag: &str) -> bool {
        if tag.is_empty() {
            return false;
        }
        match self.host().kind_clone(tag) {
            Some(OutboundKind::Pass) => true,
            Some(OutboundKind::Selector { default, .. }) => {
                let members = self.host().group_members(tag);
                if members.is_empty() {
                    return false;
                }
                let picked = self
                    .host()
                    .group_selection(tag)
                    .filter(|member| members.contains(member))
                    .or_else(|| default.filter(|member| members.contains(member)))
                    .unwrap_or_else(|| members[0].clone());
                matches!(self.host().kind_clone(&picked), Some(OutboundKind::Pass))
            }
            _ => false,
        }
    }

    /// Execute a pending resolve action on `target`
    /// (RouteActionResolve.Apply): route_only fills CacheIPs
    /// (response_ips) plus route_only_destination_ips for
    /// matching/IPOnly promotion; otherwise resolved
    /// addresses also become DestinationAddresses.
    pub async fn apply_resolve(
        self: &std::sync::Arc<Self>,
        target: &mut Target,
        req: &ResolveRequest,
    ) -> Result<(), CoreError> {
        let ips = tokio::time::timeout(
            req.timeout,
            self.host()
                .resolve_route_action(&target.host, &target.inbound, req),
        )
        .await
        .map_err(|_| msg(format!("resolve {}: timeout", target.host)))??;
        target.meta.response_ips = ips.clone();
        if req.route_only {
            // reF1nd route_only: addresses are kept for
            // matching and promoted to the dial destination
            // only for IPOnly outbounds (resolveOutbound),
            // decided at the terminal rule in route_async /
            // judge_flow. Direct/bridge/flow outbounds drop
            // them and re-resolve via their own resolver —
            // intentional deviation from official route_only,
            // which dials them from flow outbounds too.
            target.meta.route_only_destination_ips = ips;
        } else {
            target.meta.destination_ips = ips;
        }
        target.meta.resolved_rules.push(req.rule_index);
        Ok(())
    }

    /// reF1nd resolveOutbound: route-only resolved addresses
    /// become the dial destination only for IPOnlyOutbound
    /// leaves (socks version 4, vless/vmess packetaddr UDP
    /// without multiplex); direct/bridge/flow outbounds and
    /// domain proxies drop them — proxies forward the domain,
    /// flow outbounds re-resolve via domain_resolver/inner
    /// resolver. Official route_only also dials them from
    /// flow outbounds; that is an intentional deviation.
    pub fn promote_route_only_addresses(&self, target: &mut Target, plan: &RoutePlan) {
        if target.meta.route_only_destination_ips.is_empty() {
            return;
        }
        let requires_ip = match &plan.decision {
            Some(RouteDecision::Outbound(tag)) => self.outbound_is_ip_only(tag, target),
            _ => false,
        };
        if requires_ip && target.meta.destination_ips.is_empty() {
            target.meta.destination_ips =
                std::mem::take(&mut target.meta.route_only_destination_ips);
        } else {
            target.meta.route_only_destination_ips.clear();
        }
    }

    fn outbound_is_ip_only(&self, tag: &str, target: &Target) -> bool {
        match self.host().kind_clone(tag) {
            Some(OutboundKind::Socks {
                version,
                udp_over_tcp_enabled,
                ..
            }) => version == "4" && (target.network != "udp" || !udp_over_tcp_enabled),
            Some(OutboundKind::Vless {
                packet_encoding,
                multiplex,
                ..
            }) => {
                target.network == "udp"
                    && multiplex.is_none()
                    && packet_encoding.as_deref() == Some("packetaddr")
            }
            Some(OutboundKind::Vmess {
                packet_encoding,
                multiplex,
                ..
            }) => {
                target.network == "udp"
                    && multiplex.is_none()
                    && packet_encoding == "packetaddr"
                    && !target.meta.udp_connect
            }
            // protocol/tailscale/tailcat_outbound.go
            // IPOnly() = true.
            Some(OutboundKind::Tailcat(_)) => true,
            _ => false,
        }
    }

    /// Async route walk honoring resolve actions (dial paths).
    pub async fn route_async(
        self: &std::sync::Arc<Self>,
        target: &mut Target,
    ) -> Result<RoutePlan, CoreError> {
        let mut from = 0usize;
        let mut override_address: Option<String> = None;
        let mut override_port = 0u16;
        let mut options = common::RouteOptionsFields::default();
        let mut bypass = false;
        let mut bypass_rule = None;
        loop {
            let mut plan = self.route_plan(target, from, true)?;
            if plan.override_address.is_some() {
                override_address = plan.override_address.clone();
            }
            if plan.override_port != 0 {
                override_port = plan.override_port;
            }
            options.merge(&plan.options);
            bypass |= plan.bypass;
            if bypass_rule.is_none() {
                bypass_rule = plan.bypass_rule;
            }
            // Destination override persists into later rules
            // (metadata mutation upstream).
            plan.apply_override(target);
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
            let mut merged = options.clone();
            merged.merge(&plan.options);
            plan.options = merged;
            plan.bypass |= bypass;
            if plan.bypass_rule.is_none() {
                plan.bypass_rule = bypass_rule;
            }
            self.promote_route_only_addresses(target, &plan);
            return Ok(plan);
        }
    }

    /// Reject flood protection (route/rule/rule_action.go
    /// RuleActionReject.Error, dns/router.go): without `no_drop`,
    /// the 51st trigger within 30s and later ones are overwritten
    /// to `drop` until the window drains. Counted per rule.
    pub fn reject_effective_method(
        &self,
        kind: &'static str,
        rule_index: usize,
        method: common::RejectMethod,
        no_drop: bool,
    ) -> common::RejectMethod {
        if no_drop || method == common::RejectMethod::Drop {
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
        if window.len() > 50 {
            // Window full (51 recorded): further triggers
            // drop without being recorded, so a sustained
            // flood cannot grow the window past 51 entries
            // per rule; it drains as entries age out.
            self.reject_flood_dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return common::RejectMethod::Drop;
        }
        window.push_back(now);
        if window.len() > 50 {
            common::RejectMethod::Drop
        } else {
            method
        }
    }

    /// Reject triggers overwritten to `drop` by the flood
    /// window after it filled (not recorded in the window).
    pub fn reject_flood_dropped(&self) -> u64 {
        self.reject_flood_dropped
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn rule_matches(&self, rule: &Rule, target: &Target) -> bool {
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

/// sing metadata.IsDomainName (simplified label check).
fn is_domain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}
