// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    async fn dial_routed_leaf(
        self: &Arc<Self>,
        leaf: &str,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        // route/conn.go calls DialSerial for a resolved destination unless
        // the outbound owns the address race (direct). Only the final target
        // changes. Never pass the target IP list on to the proxy hop.
        if !target.meta.destination_ips.is_empty()
            && !matches!(self.kind_clone(leaf), Some(OutboundKind::Direct { .. }))
        {
            let mut candidate = target.clone();
            candidate.meta.destination_ips.clear();
            let mut failures = Vec::new();
            for ip in &target.meta.destination_ips {
                candidate.host = ip.to_string();
                match self.dial_routed_candidate(leaf, &candidate).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => failures.push(format!("{ip}: {error}")),
                }
            }
            return Err(msg(failures.join("; ")));
        }
        self.dial_routed_candidate(leaf, target).await
    }

    async fn dial_routed_candidate(
        self: &Arc<Self>,
        leaf: &str,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        if !self.kind_clone(leaf).is_some_and(|k| k.detour().is_some()) {
            return self.dial_leaf(leaf, target, 0).await;
        }
        let progress = common::dialer::DialProgress::default();
        let result = progress.scope(self.dial_leaf(leaf, target, 0)).await;
        match &result {
            Ok(_) => self.log_tagged_lazy(common::LogLevel::Debug, "outbound/detour", || {
                "detour dial_stage=ready".to_string()
            }),
            Err(_) => self.log_tagged(
                common::LogLevel::Warn,
                "outbound/detour",
                format!("detour dial_stage={}", progress.label()),
            ),
        }
        result
    }

    /// Dial `target` through the routed outbound. `via` forces a leaf tag
    /// (used for detour chains).
    pub async fn dial(self: &Arc<Self>, target: &Target) -> Result<BoxStream, CoreError> {
        self.scoped(Box::pin(self.dial_entry(target, None))).await
    }

    pub(crate) async fn dial_entry(
        self: &Arc<Self>,
        target: &Target,
        mut planned: Option<adapter::RoutePlan>,
    ) -> Result<BoxStream, CoreError> {
        // Routed inbound connection: external for interrupt
        // purposes (route/route.go). Nested dials inside an
        // existing scope keep that scope's classification.
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            return self.dial_routed(target, planned).await;
        }
        let groups = planned
            .as_mut()
            .map(|p| std::mem::take(&mut p.groups))
            .unwrap_or_default();
        let chain = Arc::new(Mutex::new((groups, true)));
        let stream = adapter::GROUP_CHAIN
            .scope(chain.clone(), self.dial_routed(target, planned))
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_stream(stream, &groups, true))
    }

    /// Dial through a named outbound/endpoint/group directly,
    /// bypassing route rules (cmd_tools.go createDialer: the
    /// outbound's own DialContext). Empty tag = default outbound.
    pub async fn dial_via(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        self.scoped(Box::pin(self.dial_via_entry(tag, target)))
            .await
    }

    async fn dial_via_entry(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        let tag = if tag.is_empty() {
            self.default_outbound_tag()
        } else {
            tag.to_string()
        };
        if !self.is_endpoint(&tag) && self.kind_clone(&tag).is_none() {
            return Err(msg(format!("outbound not found: {tag}")));
        }
        // Group DialContext equivalent: resolve inside a
        // GROUP_CHAIN scope so Touch (A6), dial-failure
        // history deletion (A5) and interrupt registration
        // see the resolved groups.
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            let leaf = self.resolve_group_network(&tag, 0, &target.network)?;
            return self.dial_leaf(&leaf, target, 0).await;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), false)));
        let engine = self.clone();
        let stream = adapter::GROUP_CHAIN
            .scope(chain.clone(), async move {
                let leaf = engine.resolve_group_network(&tag, 0, &target.network)?;
                engine.dial_leaf(&leaf, target, 0).await
            })
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_stream(stream, &groups, false))
    }

    /// Packet connection through a named outbound (tools
    /// synctime/stun dialer ListenPacket).
    pub async fn listen_packet_via(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
    ) -> Result<PacketConn, CoreError> {
        self.scoped(Box::pin(self.listen_packet_via_entry(tag, target)))
            .await
    }

    async fn listen_packet_via_entry(
        self: &Arc<Self>,
        tag: &str,
        target: &Target,
    ) -> Result<PacketConn, CoreError> {
        let tag = if tag.is_empty() {
            self.default_outbound_tag()
        } else {
            tag.to_string()
        };
        if !self.is_endpoint(&tag) && self.kind_clone(&tag).is_none() {
            return Err(msg(format!("outbound not found: {tag}")));
        }
        // Group ListenPacket equivalent, as dial_via_entry.
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            let leaf = self.resolve_group_network(&tag, 0, "udp")?;
            let dst = UdpAddr::new(target.host.clone(), target.port);
            return self
                .listen_packet_leaf(&leaf, &dst, &target.inbound, 0)
                .await;
        }
        let chain = Arc::new(Mutex::new((Vec::new(), false)));
        let engine = self.clone();
        let conn = adapter::GROUP_CHAIN
            .scope(chain.clone(), async move {
                let leaf = engine.resolve_group_network(&tag, 0, "udp")?;
                let dst = UdpAddr::new(target.host.clone(), target.port);
                engine
                    .listen_packet_leaf(&leaf, &dst, &target.inbound, 0)
                    .await
            })
            .await?;
        let groups = chain.lock().unwrap().0.clone();
        Ok(self.wrap_group_packet(conn, &groups, false))
    }

    /// box.go PreStart (cmd_tools.go createPreStartedClient):
    /// providers, rule-sets and endpoints up, no services or
    /// inbounds bound.
    pub async fn pre_start(self: &Arc<Self>) -> Result<(), CoreError> {
        self.scoped(Box::pin(self.pre_start_entry())).await
    }

    async fn pre_start_entry(self: &Arc<Self>) -> Result<(), CoreError> {
        platform::set_auto_detect_interface(self.options.route.auto_detect_interface);
        platform::set_bind_interface(self.options.route.default_interface.clone());
        platform::set_default_mark(self.options.route.default_mark);
        self.start_providers().await?;
        self.start_rule_sets().await?;
        self.start_endpoints().await?;
        self.start_bridges()?;
        Ok(())
    }

    async fn dial_routed(
        self: &Arc<Self>,
        target: &Target,
        planned: Option<adapter::RoutePlan>,
    ) -> Result<BoxStream, CoreError> {
        // FakeIP reverse mapping: route/dial by domain (dns/router.go).
        // Batch 2 ownership: hold the durable lease for
        // the connection lifetime so it is never recycled
        // under this stream; a mapping changed under the
        // lookup fails explicitly.
        let mut fakeip_hold = None;
        let mut owned;
        let target = if let Ok(ip) = target.host.parse::<IpAddr>() {
            match self.dns.dns_state.fakeip_reverse(ip) {
                Some(domain) => {
                    fakeip_hold = self.fakeip_hold(ip, &domain)?;
                    owned = target.clone();
                    owned.host = domain;
                    &owned
                }
                None if self.is_fakeip_ip(ip) => {
                    // No mapping (restart without store_fakeip,
                    // or another app's fake address): dialing
                    // the fake address literally only times
                    // out, fail fast with the reason instead.
                    return Err(msg(format!(
                        "fakeip {ip} has no domain mapping (mapping lost or not allocated by this instance)"
                    )));
                }
                None => target,
            }
        } else {
            target
        };
        let mut owned_target = target.clone();
        // The inbound already applied each action in order. Re-routing
        // the new address/port here could select a different outbound.
        let plan = if let Some(plan) = planned {
            self.route
                .promote_route_only_addresses(&mut owned_target, &plan);
            plan
        } else {
            self.route_async(&mut owned_target).await?
        };
        let target = &owned_target;
        match plan
            .decision
            .ok_or_else(|| msg("route: no terminal decision"))?
        {
            RouteDecision::Outbound(leaf) => {
                let route_tls = tls::tls::RouteTlsFragment {
                    fragment: target.meta.tls_fragment,
                    record_fragment: target.meta.tls_record_fragment,
                    disorder_fragment: target.meta.tls_disorder_fragment,
                    fallback_delay: target.meta.tls_fragment_fallback_delay,
                    spoof: target.meta.tls_spoof.clone(),
                    spoof_method: target.meta.tls_spoof_method.clone(),
                    spoof_consumed: Default::default(),
                };
                let stream = net::with_route_dialer_override(
                    net::RouteDialerOverride {
                        network_strategy: target.meta.route_network_strategy.clone(),
                        fallback_delay: target.meta.route_fallback_delay,
                    },
                    tls::tls::with_route_tls_fragment(
                        route_tls.clone(),
                        Box::pin(self.dial_routed_leaf(&leaf, target)),
                    ),
                )
                .await
                .map_err(|error| {
                    self.log_tagged(
                        common::LogLevel::Warn,
                        &self.outbound_log_tag(&leaf),
                        format!(
                            "dial {}:{} via {leaf} failed: {error}",
                            target.host, target.port
                        ),
                    );
                    error
                })?;
                // Route tls_spoof not consumed by an outbound
                // TLS dial (direct outbound) wraps the
                // returned stream: the user's own
                // ClientHello gets the decoy injection.
                let stream = tls::tls::wrap_route_spoof(stream, &route_tls)?;
                let stream = self.track_connection(stream, target, &leaf, plan.matched_rule);
                Ok(Self::hold_stream(stream, fakeip_hold))
            }
            RouteDecision::Reject { .. } => {
                self.log_tagged(
                    common::LogLevel::Info,
                    "router",
                    format!(
                        "connection to {}:{} rejected by route rule",
                        target.host, target.port
                    ),
                );
                Err(msg("rejected by route rule"))
            }
            RouteDecision::HijackDns => Err(msg("hijack-dns handled at inbound")),
        }
    }

    /// Dial an accepted TUN flow through its resolved
    /// leaf (handoff: no second rule walk/group pick).
    /// Phase 3f: the tunnel domain owns the dial_accepted
    /// orchestration (leaf-None routed dial included);
    /// route TLS fragment/spoof wrapping, leaf dial,
    /// traffic tracking and group interrupt wrapping stay
    /// engine assembly behind
    /// `adapter::TunnelContext::accepted_dial_leaf`.
    pub(crate) async fn dial_accepted_leaf_entry(
        self: &Arc<Self>,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
        groups: &[String],
    ) -> Result<BoxStream, CoreError> {
        self.urltest_touch_groups(groups);
        let route_tls = tls::tls::RouteTlsFragment {
            fragment: target.meta.tls_fragment,
            record_fragment: target.meta.tls_record_fragment,
            disorder_fragment: target.meta.tls_disorder_fragment,
            fallback_delay: target.meta.tls_fragment_fallback_delay,
            spoof: target.meta.tls_spoof.clone(),
            spoof_method: target.meta.tls_spoof_method.clone(),
            spoof_consumed: Default::default(),
        };
        let stream = net::with_route_dialer_override(
            net::RouteDialerOverride {
                network_strategy: target.meta.route_network_strategy.clone(),
                fallback_delay: target.meta.route_fallback_delay,
            },
            tls::tls::with_route_tls_fragment(
                route_tls.clone(),
                Box::pin(self.dial_routed_leaf(leaf, target)),
            ),
        )
        .await
        .map_err(|error| {
            self.log_tagged(
                common::LogLevel::Warn,
                &self.outbound_log_tag(leaf),
                format!(
                    "dial {}:{} via {leaf} failed: {error}",
                    target.host, target.port
                ),
            );
            error
        })?;
        let stream = tls::tls::wrap_route_spoof(stream, &route_tls)?;
        let stream = self.track_connection(stream, target, leaf, matched_rule);
        Ok(self.wrap_group_stream(stream, groups, true))
    }

    /// Listen packet for an accepted TUN UDP flow (handoff).
    pub(crate) async fn listen_packet_accepted(
        self: &Arc<Self>,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
        groups: &[String],
    ) -> Result<PacketConn, CoreError> {
        self.urltest_touch_groups(groups);
        if target.meta.tls_spoof.is_some() {
            return Err(msg(
                "route tls_spoof: TCP ClientHello injection only, not applicable to UDP",
            ));
        }
        let conn = self
            .listen_routed_leaf(leaf, target)
            .await
            .map_err(|error| {
                self.log_tagged(
                    common::LogLevel::Warn,
                    &self.outbound_log_tag(leaf),
                    format!(
                        "udp listen {}:{} via {leaf} failed: {error}",
                        target.host, target.port
                    ),
                );
                error
            })?;
        let conn = self.track_packet_connection(conn, target, leaf, matched_rule);
        Ok(self.wrap_group_packet(conn, groups, true))
    }
}
