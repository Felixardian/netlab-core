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

use crate::Engine;
use adapter::{ResolveRequest, RouteDecision, RoutePlan, SniffRequest};
use common::{msg, CoreError, Target};
use option::{OutboundKind, Rule, RuleAction};

impl Engine {
    /// Terminal route decision for a target without dialing
    /// (host/difftest surface over the same first-match walk
    /// the dial path uses, route/route.go matchRule).
    pub fn route_decision(&self, target: &Target) -> Result<RouteDecision, CoreError> {
        self.route(target)
    }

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
        // Working copy: route-options / sniff-override mutate the
        // destination for later rules (route/route.go matchRule
        // metadata), not just the final dial.
        let mut target = self.with_host_environment(target);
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
            options: &option::RouteOptionsFields,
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
                        let leaf = self.resolve_group_network(outbound, 0, &target.network)?;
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
                                .and_then(option::parse_duration)
                                .filter(|d| !d.is_zero())
                                .unwrap_or_else(|| self.dns_timeout()),
                            strategy: strategy.clone(),
                            match_only: *match_only,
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
                    let leaf = self.resolve_group_network(outbound, 0, &target.network)?;
                    plan.matched_rule = Some(index);
                    plan.decision = Some(RouteDecision::Outbound(leaf));
                    return Ok(plan);
                }
            }
        }
        let final_tag = self.default_outbound_tag();
        plan.decision = Some(RouteDecision::Outbound(self.resolve_group_network(
            &final_tag,
            0,
            &target.network,
        )?));
        Ok(plan)
    }

    /// Default outbound (adapter/outbound/manager.go Initialize):
    /// route.final if set (outbound or endpoint), else the first
    /// outbound, else the implicit direct outbound (tag
    /// "direct", synthesized in kind_clone). Endpoints are never
    /// picked implicitly.
    pub(crate) fn default_outbound_tag(&self) -> String {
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
    pub(crate) fn is_pass_outbound(&self, tag: &str) -> bool {
        if tag.is_empty() {
            return false;
        }
        match self.kind_clone(tag) {
            Some(OutboundKind::Pass) => true,
            Some(OutboundKind::Selector { default, .. }) => {
                let members = self.group_members(tag);
                if members.is_empty() {
                    return false;
                }
                let picked = self
                    .selections
                    .lock()
                    .unwrap()
                    .get(tag)
                    .cloned()
                    .filter(|member| members.contains(member))
                    .or_else(|| default.filter(|member| members.contains(member)))
                    .unwrap_or_else(|| members[0].clone());
                matches!(self.kind_clone(&picked), Some(OutboundKind::Pass))
            }
            _ => false,
        }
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
            self.resolve_domain_with_options(
                &target.host,
                req.server.as_deref(),
                req.strategy.as_deref(),
                &target.inbound,
                true,
                &crate::dns::ResolveQueryOptions {
                    disable_cache: req.disable_cache,
                    disable_optimistic_cache: req.disable_optimistic_cache,
                    rewrite_ttl: req.rewrite_ttl,
                    client_subnet: req.client_subnet.clone(),
                },
            ),
        )
        .await
        .map_err(|_| msg(format!("resolve {}: timeout", target.host)))??;
        target.meta.response_ips = ips.clone();
        if req.route_only && !req.match_only {
            // DestinationAddressesRouteOnly: addresses are
            // kept for matching and promoted to the dial
            // destination only for IP-requiring outbounds
            // (resolveOutbound), decided at the terminal
            // rule in route_async / judge_flow.
            target.meta.route_only_destination_ips = ips;
        } else if !req.match_only {
            target.meta.destination_ips = ips;
        }
        target.meta.resolved_rules.push(req.rule_index);
        Ok(())
    }

    /// route/route.go resolveOutbound: route-only resolved
    /// addresses become the dial destination only when the
    /// selected leaf requires IPs (FlowOutbound: direct,
    /// bridge and the VPN endpoints; IPOnlyOutbound:
    /// socks version 4, vless/vmess packetaddr UDP without
    /// multiplex, tailcat); otherwise they are dropped so
    /// the domain is forwarded as-is.
    pub(crate) fn promote_route_only_addresses(&self, target: &mut Target, plan: &RoutePlan) {
        if target.meta.route_only_destination_ips.is_empty() {
            return;
        }
        let requires_ip = match &plan.decision {
            Some(RouteDecision::Outbound(tag)) => self.outbound_requires_ip(tag, target),
            _ => false,
        };
        if requires_ip && target.meta.destination_ips.is_empty() {
            target.meta.destination_ips =
                std::mem::take(&mut target.meta.route_only_destination_ips);
        } else {
            target.meta.route_only_destination_ips.clear();
        }
    }

    fn outbound_requires_ip(&self, tag: &str, target: &Target) -> bool {
        if self.options.endpoints.iter().any(|e| e.tag == tag) {
            return true;
        }
        match self.kind_clone(tag) {
            Some(OutboundKind::Direct { .. } | OutboundKind::Bridge { .. }) => true,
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
            _ => false,
        }
    }

    /// Async route walk honoring resolve actions (dial paths).
    pub(crate) async fn route_async(
        self: &std::sync::Arc<Self>,
        target: &mut Target,
    ) -> Result<RoutePlan, CoreError> {
        let mut from = 0usize;
        let mut override_address: Option<String> = None;
        let mut override_port = 0u16;
        let mut options = option::RouteOptionsFields::default();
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

#[cfg(test)]
mod tests {
    use crate::Engine;
    use adapter::{RouteDecision, RoutePlan};
    use option::RejectMethod;
    use std::net::IpAddr;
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
    fn target(host: &str) -> common::Target {
        common::Target {
            host: host.into(),
            port: 443,
            network: "tcp".into(),
            inbound: "mixed_in".into(),
            meta: Default::default(),
        }
    }

    fn decision_tag(engine: &Engine, target: &common::Target) -> String {
        match engine.route_plan(target, 0, false).unwrap().decision {
            Some(adapter::RouteDecision::Outbound(tag)) => tag,
            other => panic!("expected outbound decision, got {other:?}"),
        }
    }

    #[test]
    fn bypass_and_sniff_override_destination() {
        // Bypass without outbound continues matching (matchRule);
        // with outbound it is terminal. Sniff-override replaces
        // the IP destination for later rules and the dial.
        let engine = Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"direct"},
                                 {"type":"block","tag":"block"}],
                    "route":{"rules":[
                      {"domain_suffix":"example.com","action":"bypass"},
                      {"domain_suffix":"example.com","action":"route","outbound":"block"},
                      {"action":"bypass","outbound":"direct"}],
                      "final":"block"}}"#,
            )
            .unwrap(),
        );
        let plan = engine
            .route_plan(&target("www.example.com"), 0, false)
            .unwrap();
        assert!(plan.bypass);
        assert_eq!(decision_tag(&engine, &target("www.example.com")), "block");
        assert_eq!(decision_tag(&engine, &target("other.test")), "direct");

        let engine = Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"direct"},
                                 {"type":"block","tag":"block"}],
                    "route":{"rules":[
                      {"action":"sniff-override-destination"},
                      {"domain_suffix":"example.com","action":"route","outbound":"block"}],
                      "final":"direct"}}"#,
            )
            .unwrap(),
        );
        let mut sniffed = target("203.0.113.7");
        sniffed.meta.sniffed_domain = Some("www.example.com".into());
        let plan = engine.route_plan(&sniffed, 0, false).unwrap();
        assert_eq!(plan.override_address.as_deref(), Some("www.example.com"));
        assert_eq!(decision_tag(&engine, &sniffed), "block");
        // No sniffed domain: destination unchanged, final applies.
        assert_eq!(decision_tag(&engine, &target("203.0.113.7")), "direct");
    }

    #[test]
    fn route_options_fields_carried() {
        let engine = Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                    "route":{"auto_detect_interface":true,"rules":[
                      {"action":"route-options","network_strategy":"fallback",
                       "fallback_delay":"250ms","udp_connect":true,
                       "udp_timeout":"30s","tls_fragment":true,
                       "tls_fragment_fallback_delay":"100ms"},
                      {"action":"route","outbound":"direct",
                       "udp_disable_domain_unmapping":true}],
                      "final":"direct"}}"#,
            )
            .unwrap(),
        );
        let plan = engine.route_plan(&target("example.com"), 0, false).unwrap();
        assert_eq!(plan.options.network_strategy.as_deref(), Some("fallback"));
        assert_eq!(
            plan.options.fallback_delay,
            Some(std::time::Duration::from_millis(250))
        );
        assert!(plan.options.udp_connect);
        assert_eq!(
            plan.options.udp_timeout,
            Some(std::time::Duration::from_secs(30))
        );
        assert!(plan.options.tls_fragment);
        assert!(plan.options.udp_disable_domain_unmapping);
        let mut applied = target("example.com");
        plan.apply_override(&mut applied);
        assert_eq!(
            applied.meta.route_network_strategy.as_deref(),
            Some("fallback")
        );
        assert!(applied.meta.tls_fragment);
        // tls_spoof is carried to the dial/TLS layers
        // (transport tls_spoof.rs); spoof_method alone and
        // fragment+record_fragment conflict match upstream.
        let engine = Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                    "route":{"rules":[
                      {"action":"route-options","tls_spoof":"decoy.example",
                       "tls_spoof_method":"wrong-ack"}],
                      "final":"direct"}}"#,
            )
            .unwrap(),
        );
        let plan = engine.route_plan(&target("example.com"), 0, false).unwrap();
        assert_eq!(plan.options.tls_spoof.as_deref(), Some("decoy.example"));
        assert_eq!(plan.options.tls_spoof_method.as_deref(), Some("wrong-ack"));
        let mut applied = target("example.com");
        plan.apply_override(&mut applied);
        assert_eq!(applied.meta.tls_spoof.as_deref(), Some("decoy.example"));
        assert_eq!(applied.meta.tls_spoof_method.as_deref(), Some("wrong-ack"));
        for (config, needle) in [
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"rules":[{"action":"route-options","tls_spoof_method":"wrong-ack"}]}}"#,
                "spoof_method requires spoof",
            ),
            (
                r#"{"outbounds":[{"type":"direct","tag":"d"}],
                    "route":{"rules":[{"action":"route-options","tls_fragment":true,
                                        "tls_record_fragment":true}]}}"#,
                "mutually exclusive",
            ),
        ] {
            let error = option::parse(config).unwrap_err().to_string();
            assert!(error.contains(needle), "{error}");
        }
    }

    #[test]
    fn final_implicit_direct_and_endpoint_only() {
        // No outbounds: implicit direct (manager Initialize).
        let engine = Engine::new(option::parse(r#"{}"#).unwrap());
        assert_eq!(decision_tag(&engine, &target("example.com")), "direct");
        assert!(matches!(
            engine.kind_clone("direct"),
            Some(option::OutboundKind::Direct { .. })
        ));
        // Endpoint-only: default is still implicit direct, never
        // the endpoint; final naming the endpoint uses it.
        let engine = Engine::new(
            option::parse(
                r#"{"endpoints":[{"type":"wireguard","tag":"wg",
                    "address":["172.16.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers":[{"address":"203.0.113.1","port":51820,
                              "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                              "allowed_ips":["0.0.0.0/0"]}]}]}"#,
            )
            .unwrap(),
        );
        assert_eq!(decision_tag(&engine, &target("example.com")), "direct");
        // Named final that does not exist errors at parse.
        let error = option::parse(r#"{"route":{"final":"direct"}}"#)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("default outbound not found: direct"),
            "{error}"
        );
    }

    #[test]
    fn pass_only_direct_or_selector_selected() {
        // Selector selected=pass continues; urltest/loadbalance
        // whose leaf would be pass do not (isPassOutbound), and
        // checking does not consume their selection.
        let engine = Engine::new(
            option::parse(
                r#"{"outbounds":[
                     {"type":"pass","tag":"pass"},
                     {"type":"direct","tag":"direct"},
                     {"type":"block","tag":"block"},
                     {"type":"selector","tag":"sel","outbounds":["pass","direct"],"default":"pass"},
                     {"type":"urltest","tag":"auto","outbounds":["pass"]},
                     {"type":"loadbalance","tag":"lb","outbounds":["pass"]}],
                    "route":{"rules":[
                      {"domain_suffix":"a.test","action":"route","outbound":"sel"},
                      {"domain_suffix":"b.test","action":"route","outbound":"auto"},
                      {"domain_suffix":"c.test","action":"route","outbound":"lb"}],
                      "final":"block"}}"#,
            )
            .unwrap(),
        );
        assert_eq!(decision_tag(&engine, &target("x.a.test")), "block");
        assert_eq!(decision_tag(&engine, &target("x.b.test")), "pass");
        assert_eq!(decision_tag(&engine, &target("x.c.test")), "pass");
    }

    #[test]
    fn rule_disabled_toggle_by_uuid() {
        let engine = Engine::new(
            option::parse(
                r#"{"outbounds":[{"type":"direct","tag":"direct"},
                                 {"type":"block","tag":"block"}],
                    "route":{"rules":[{"action":"route","outbound":"block"}],
                             "final":"direct"}}"#,
            )
            .unwrap(),
        );
        assert_eq!(decision_tag(&engine, &target("example.com")), "block");
        let uuid = engine.rule_uuids[0].clone();
        assert_eq!(uuid.len(), 36);
        assert!(engine.toggle_rule_status(&uuid));
        assert_eq!(decision_tag(&engine, &target("example.com")), "direct");
        assert!(engine.toggle_rule_status(&uuid));
        assert_eq!(decision_tag(&engine, &target("example.com")), "block");
        assert!(!engine.toggle_rule_status("no-such-uuid"));
    }

    #[test]
    fn find_process_gating() {
        // No process condition and no find_process: owner finder
        // must not run. A package condition enables owner level;
        // find_process enables path level.
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let make = |config: &str| {
            let engine = Engine::new(option::parse(config).unwrap());
            let calls = calls.clone();
            engine.set_owner_finder(Some(Arc::new(move |_, _, _, _, _| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            })));
            engine
        };
        let mut flow = target("example.com");
        flow.meta.source_ip = Some("127.0.0.1".parse().unwrap());
        flow.meta.source_port = Some(12345);
        let engine = make(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#);
        assert_eq!(engine.find_process_level(), 0);
        let _ = engine.route_plan(&flow, 0, false).unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        let engine = make(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rules":[{"package_name":"com.example","outbound":"direct"}]}}"#,
        );
        assert_eq!(engine.find_process_level(), 1);
        let _ = engine.route_plan(&flow, 0, false).unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        let engine = make(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"find_process":true}}"#,
        );
        assert_eq!(engine.find_process_level(), 2);
    }
    #[test]
    fn route_only_addresses_promoted_only_for_ip_outbounds() {
        // resolveOutbound: direct (flow) keeps route-only
        // addresses as the dial destination; a domain
        // proxy (socks5) drops them.
        let engine = Engine::new(
            option::parse(
                r#"{"outbounds":[
                    {"type":"direct","tag":"direct"},
                    {"type":"socks","tag":"proxy","server":"192.0.2.1","server_port":1080}
                ]}"#,
            )
            .unwrap(),
        );
        let plan_for = |tag: &str| RoutePlan {
            decision: Some(RouteDecision::Outbound(tag.into())),
            ..Default::default()
        };
        let mut flow = target("example.com");
        flow.meta.route_only_destination_ips = vec!["203.0.113.7".parse().unwrap()];
        engine.promote_route_only_addresses(&mut flow, &plan_for("direct"));
        assert_eq!(
            flow.meta.destination_ips,
            vec!["203.0.113.7".parse::<IpAddr>().unwrap()]
        );
        let mut flow = target("example.com");
        flow.meta.route_only_destination_ips = vec!["203.0.113.7".parse().unwrap()];
        engine.promote_route_only_addresses(&mut flow, &plan_for("proxy"));
        assert!(flow.meta.destination_ips.is_empty());
        assert!(flow.meta.route_only_destination_ips.is_empty());
    }
}
