//! TUN JudgeFlow / route pre-match (official:
//! `protocol/tun/inbound.go` JudgeFlow, `route/route.go`
//! PreMatch/preMatchFlow, `adapter/router.go` PreMatchResult,
//! `protocol/bridge/outbound.go` and
//! `protocol/direct/outbound.go` PreMatchFlow).
//!
//! The walk reuses the L4 rule evaluator (`route_plan`) with
//! sniff/resolve pending actions executed inline: TCP sniff
//! stops pre-match (accept, L4 sniffs the stream), UDP sniff
//! uses the first packet payload. A bypass rule without an
//! outbound returns a bypass verdict at that rule (plain TUN
//! dispatcher falls back to accept and L4 matching skips the
//! bypass rule, exactly as upstream; true kernel bypass needs
//! the auto_redirect nfqueue stage). Bypass/route to a flow
//! outbound (bridge, endpoint, direct-ICMP) returns a packet
//! port; anything else accepts with the resolved leaf as
//! handoff so L4 does not re-walk or re-pick a group member.
//!
//! Deviations, stated explicitly:
//! - Loadbalance peek/commit is approximated by resolving the
//!   group once in pre-match and handing the leaf to L4 (no
//!   second pick, so no drift; the pick is consumed even when
//!   the flow then accepts).
//! - The local-endpoint handoff cache is the verdict handoff
//!   itself (leaf + target), not a separate cache keyed by
//!   tuple; a retransmitted SYN after the accept entry expired
//!   re-judges.
//! - Domain destinations for flow outbounds (FakeIP /
//!   override / sniff-override) resolve through the leaf's
//!   domain resolver when configured, else the DNS router;
//!   resolution failure accepts to L4 instead of dropping.

use crate::manager::TunnelManager;
use adapter::{FlowAction, FlowJudgeRequest, FlowPort, FlowVerdict, RouteDecision};
use common::OutboundKind;
use common::{msg, CoreError, Target};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

/// B-T5: route/splice.go packetTimeout as a verdict value:
/// route-action udp_timeout, else sniffed-protocol timeout,
/// else port-protocol timeout. Consumers cap it by the
/// inbound session timeout (packet_timeout / tun dispatch).
fn verdict_packet_timeout(
    route_udp_timeout: Option<std::time::Duration>,
    target: &Target,
) -> Option<std::time::Duration> {
    route_udp_timeout
        .filter(|t| !t.is_zero())
        .or_else(|| {
            target
                .meta
                .protocol
                .as_deref()
                .and_then(crate::udp::sniffed_protocol_timeout)
        })
        .or_else(|| crate::udp::protocol_timeout(target.port))
}

impl TunnelManager {
    /// JudgeFlow entry (DialContext::judge_flow). Runs inside
    /// a group-chain scope so selector/urltest/loadbalance
    /// picks are recorded for interrupt registration.
    pub async fn judge_flow(
        self: &Arc<Self>,
        request: &FlowJudgeRequest,
    ) -> Result<FlowVerdict, CoreError> {
        // Batch 2 ownership: hold the durable FakeIP
        // lease before judging, so the address cannot be
        // recycled under this flow; the hold rides the
        // verdict (dispatcher accept entry / bridge task
        // / forwarded-flow state) for the flow lifetime.
        // A mapping changed under the lookup fails the
        // flow explicitly instead of routing stale.
        let fakeip_hold = match self.host().fakeip_reverse_hold(request.destination.ip())? {
            Some((_, hold)) => hold,
            None => None,
        };
        if adapter::GROUP_CHAIN.try_with(|_| ()).is_ok() {
            let mut verdict = self.judge_flow_inner(request).await?;
            verdict.fakeip_hold = fakeip_hold;
            return Ok(verdict);
        }
        let chain = Arc::new(Mutex::new((Vec::new(), true)));
        let mut verdict = adapter::GROUP_CHAIN
            .scope(chain.clone(), self.judge_flow_inner(request))
            .await?;
        verdict.fakeip_hold = fakeip_hold;
        verdict.groups = chain.lock().unwrap().0.clone();
        if let Some(target) = &verdict.target {
            verdict.udp_disable_domain_unmapping |= target.meta.udp_disable_domain_unmapping;
        }
        // Flow tracker interrupt registration needs the groups
        // resolved during the walk.
        if let Some(tracker) = &verdict.tracker {
            tracker.set_interrupt(
                self.host()
                    .register_group_connection(&verdict.groups, true)
                    .map(|handle| handle as Arc<dyn adapter::FlowHandle>),
            );
        }
        Ok(verdict)
    }

    async fn judge_flow_inner(
        self: &Arc<Self>,
        request: &FlowJudgeRequest,
    ) -> Result<FlowVerdict, CoreError> {
        let dst_ip = request.destination.ip();
        // DNS-hijack address + UDP: hijack before routing
        // (protocol/tun/inbound.go JudgeFlow).
        if request.dns_hijack_address && request.network == "udp" {
            let mut verdict = FlowVerdict::new(FlowAction::HijackDns);
            verdict.dns_hijack_address = true;
            return Ok(verdict);
        }
        let mut target = Target {
            host: dst_ip.to_string(),
            port: request.destination.port(),
            network: request.network.clone(),
            inbound: request.inbound.clone(),
            meta: common::TargetMeta {
                source_ip: Some(request.source.ip()),
                source_port: if request.network == "icmp" {
                    None
                } else {
                    Some(request.source.port())
                },
                // ProtocolDNS marking: hijack address or port
                // 53 (UDP payload sniffing refines it below).
                protocol: (request.dns_hijack_address || request.destination.port() == 53)
                    .then(|| "dns".to_string()),
                pre_match: true,
                ..Default::default()
            },
        };
        // FakeIP destinations route by their reverse domain.
        if let Some(domain) = self.host().fakeip_reverse(dst_ip) {
            target.host = domain;
        }
        if request.network == "udp"
            && target.meta.protocol.is_none()
            && looks_like_dns_query(&request.first_payload)
        {
            target.meta.protocol = Some("dns".to_string());
        }

        // Pre-match walk with sniff/resolve pending actions.
        let mut from = 0usize;
        let mut collected_override: Option<String> = None;
        let mut collected_override_port = 0u16;
        let mut collected_options = common::RouteOptionsFields::default();
        let plan = loop {
            let plan = self.host().route_plan(&target, from, true)?;
            // Bypass without outbound returns at that rule,
            // before any later sniff/resolve/terminal action
            // in the same walk (route PreMatch).
            if plan.bypass_rule.is_some() {
                if plan.options.tls_spoof.is_some() || collected_options.tls_spoof.is_some() {
                    return Err(msg(
                        "route tls_spoof: cannot inject on a bypassed TUN flow (no stream)",
                    ));
                }
                let mut verdict = FlowVerdict::new(FlowAction::Bypass);
                verdict.bypass = true;
                verdict.dns_hijack_address = request.dns_hijack_address;
                plan.apply_override(&mut target);
                verdict.udp_timeout = verdict_packet_timeout(plan.options.udp_timeout, &target);
                verdict.target = Some(target);
                verdict.local_stack = request.network == "icmp"
                    && (request.local_address || request.dns_hijack_address);
                return Ok(verdict);
            }
            if plan.override_address.is_some() {
                collected_override = plan.override_address.clone();
            }
            if plan.override_port != 0 {
                collected_override_port = plan.override_port;
            }
            collected_options.merge(&plan.options);
            plan.apply_override(&mut target);
            if let Some(req) = &plan.resolve {
                let req = req.clone();
                self.host().apply_resolve(&mut target, &req).await?;
                from = req.rule_index + 1;
                continue;
            }
            if let Some(sniff) = &plan.sniff {
                if request.network != "udp" {
                    // TCP pre-match stops at sniff: accept and
                    // let L4 sniff the stream, then route.
                    let mut verdict = FlowVerdict::accept();
                    verdict.target = Some(target);
                    verdict.dns_hijack_address = request.dns_hijack_address;
                    verdict.udp_timeout = collected_options.udp_timeout;
                    return Ok(verdict);
                }
                // UDP: sniff the first packet payload and keep
                // matching with the sniffed metadata.
                let (protocol, domain) = self
                    .host()
                    .sniff_packet(&request.first_payload, &sniff.sniffers);
                if let Some(protocol) = protocol {
                    target.meta.protocol = Some(protocol);
                }
                if let Some(domain) = domain {
                    target.meta.sniffed_domain = Some(domain);
                }
                from = sniff.rule_index + 1;
                continue;
            }
            break plan;
        };
        let mut plan = plan;
        if plan.override_address.is_none() {
            plan.override_address = collected_override;
        }
        if plan.override_port == 0 {
            plan.override_port = collected_override_port;
        }
        let mut merged = collected_options;
        merged.merge(&plan.options);
        plan.options = merged;
        plan.apply_override(&mut target);
        self.host().promote_route_only_addresses(&mut target, &plan);
        let udp_timeout = verdict_packet_timeout(plan.options.udp_timeout, &target);
        let matched_rule = plan.matched_rule;

        let decision = plan
            .decision
            .clone()
            .ok_or_else(|| msg("route: no terminal decision"))?;
        match decision {
            RouteDecision::Reject { method, no_drop } => {
                let mut verdict = FlowVerdict::new(FlowAction::Reject { method, no_drop });
                verdict.target = Some(target);
                verdict.matched_rule = matched_rule;
                Ok(verdict)
            }
            RouteDecision::HijackDns => {
                if request.network == "udp" {
                    let mut verdict = FlowVerdict::new(FlowAction::HijackDns);
                    verdict.target = Some(target);
                    verdict.matched_rule = matched_rule;
                    verdict.dns_hijack_address = request.dns_hijack_address;
                    verdict.hijack_dns = true;
                    Ok(verdict)
                } else {
                    // TCP/ICMP hijack-dns: accept; the stream
                    // handler re-checks the rule (existing
                    // behavior), ICMP falls through to accept.
                    let mut verdict = FlowVerdict::accept();
                    verdict.target = Some(target);
                    verdict.matched_rule = matched_rule;
                    verdict.dns_hijack_address = request.dns_hijack_address;
                    verdict.hijack_dns = true;
                    verdict.local_stack = request.network == "icmp"
                        && (request.local_address || request.dns_hijack_address);
                    Ok(verdict)
                }
            }
            RouteDecision::Outbound(leaf) => {
                self.flow_or_accept(
                    request,
                    target,
                    leaf,
                    matched_rule,
                    udp_timeout,
                    plan.bypass_outbound,
                )
                .await
            }
        }
    }

    /// Terminal outbound decision: packet-forward when the
    /// leaf is a flow outbound for this network/destination,
    /// else accept with handoff (or bypass without port).
    #[allow(clippy::too_many_arguments)]
    async fn flow_or_accept(
        self: &Arc<Self>,
        request: &FlowJudgeRequest,
        target: Target,
        leaf: String,
        matched_rule: Option<usize>,
        udp_timeout: Option<std::time::Duration>,
        bypass_outbound: bool,
    ) -> Result<FlowVerdict, CoreError> {
        if bypass_outbound && target.meta.tls_spoof.is_some() {
            return Err(msg(
                "route tls_spoof: cannot inject on a bypassed TUN flow (no stream)",
            ));
        }
        let dst_ip = request.destination.ip();
        let accept = |action: FlowAction| {
            let mut verdict = FlowVerdict::new(action.clone());
            verdict.target = Some(target.clone());
            verdict.leaf = if action == FlowAction::Bypass {
                None
            } else {
                Some(leaf.clone())
            };
            verdict.matched_rule = matched_rule;
            verdict.udp_timeout = udp_timeout;
            verdict.bypass = bypass_outbound;
            verdict.dns_hijack_address = request.dns_hijack_address;
            verdict.local_stack =
                request.network == "icmp" && (request.local_address || request.dns_hijack_address);
            verdict
        };
        // TCP to a DNS-hijack address accepts (ProtocolDNS),
        // never flows.
        if request.dns_hijack_address && request.network == "tcp" {
            return Ok(accept(FlowAction::Accept));
        }
        // ICMP echo to the TUN/hijack address is answered by
        // the stack, never forwarded (route reject already
        // applied in the walk above).
        if request.network == "icmp" && (request.local_address || request.dns_hijack_address) {
            return Ok(accept(FlowAction::Accept));
        }

        // Resolve the flow port for eligible leaves.
        let port: Option<Arc<dyn FlowPort>> = if self.is_endpoint(&leaf) {
            // Endpoint local destination: local accept, never
            // forward back into the endpoint.
            let endpoint = self.endpoint_node(&leaf).await?;
            if endpoint.local_addresses().contains(&dst_ip) {
                return Ok(accept(FlowAction::Accept));
            }
            endpoint.flow_port()
        } else {
            match self.kind_clone(&leaf) {
                Some(OutboundKind::Bridge { .. }) => {
                    if self.is_local_destination(dst_ip) {
                        self.log_tagged(
                            common::LogLevel::Warn, &common::instance_log_tag("outbound", "bridge", &leaf),
                            format!(
                                "rejected connection to local destination {dst_ip}: traffic to local addresses is not supported by bridge, exclude them in route rules"
                            ),
                        );
                        let mut verdict = FlowVerdict::new(FlowAction::Reject {
                            method: common::RejectMethod::Default,
                            no_drop: false,
                        });
                        verdict.target = Some(target);
                        verdict.matched_rule = matched_rule;
                        return Ok(verdict);
                    }
                    self.bridge_port(&leaf)
                }
                Some(OutboundKind::Direct { detour: None, .. }) if request.network == "icmp" => {
                    if self.in_tun_range(dst_ip) {
                        let mut verdict = FlowVerdict::new(FlowAction::Reject {
                            method: common::RejectMethod::Default,
                            no_drop: false,
                        });
                        verdict.target = Some(target);
                        verdict.matched_rule = matched_rule;
                        return Ok(verdict);
                    }
                    Some(crate::ping::ping_port())
                }
                _ => None,
            }
        };
        let Some(port) = port else {
            // Not a flow outbound (or backend not started):
            // bypass-with-outbound degrades to bypass, route
            // accepts with handoff. A bridge leaf without a
            // started backend accepts and the L4 dial errors
            // explicitly, as before.
            return Ok(accept(if bypass_outbound {
                FlowAction::Bypass
            } else {
                FlowAction::Accept
            }));
        };

        // DNAT destination: override/FakeIP/sniff domain
        // resolved to an IP, or override IP/port.
        let destination = match self.flow_destination(request, &target, &leaf).await {
            Ok(destination) => destination,
            Err(error) => {
                self.log_tagged_lazy(
                    common::LogLevel::Debug, &self.host().outbound_log_tag(&leaf),
                    || format!(
                        "pre-match flow destination {}:{} via {leaf} unresolved ({error}), accepting to L4",
                        target.host, target.port
                    ),
                );
                return Ok(accept(FlowAction::Accept));
            }
        };

        let tracker = self.host().new_flow_tracker(&target, &leaf, matched_rule)?;
        let mut verdict = FlowVerdict::new(if bypass_outbound {
            FlowAction::Bypass
        } else {
            FlowAction::Flow
        });
        verdict.udp_disable_domain_unmapping = target.meta.udp_disable_domain_unmapping;
        verdict.port = Some(port);
        verdict.destination = destination;
        verdict.udp_timeout = udp_timeout;
        verdict.tracker = Some(tracker);
        verdict.target = Some(target);
        verdict.leaf = Some(leaf);
        verdict.matched_rule = matched_rule;
        verdict.bypass = bypass_outbound;
        verdict.dns_hijack_address = request.dns_hijack_address;
        Ok(verdict)
    }

    /// Packet destination for a flow verdict: `None` keeps the
    /// packet destination; `Some` is the DNAT target.
    async fn flow_destination(
        self: &Arc<Self>,
        request: &FlowJudgeRequest,
        target: &Target,
        leaf: &str,
    ) -> Result<Option<SocketAddr>, CoreError> {
        let packet_dst = request.destination;
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            if ip == packet_dst.ip() && target.port == packet_dst.port() {
                return Ok(None);
            }
            return Ok(Some(SocketAddr::new(ip, target.port)));
        }
        // Domain destination (FakeIP/override/sniff-override):
        // resolve through the leaf's domain resolver.
        let resolver = self.leaf_domain_resolver(leaf);
        let ips = self
            .host()
            .resolve_domain(
                &target.host,
                resolver.as_ref().and_then(|r| r.server_tag()),
                resolver.as_ref().and_then(|r| r.strategy.as_deref()),
                &target.inbound,
                request.network == "tcp",
            )
            .await?;
        let ip = ips
            .iter()
            .find(|ip| ip.is_ipv6() == packet_dst.is_ipv6())
            .or_else(|| ips.first())
            .copied()
            .ok_or_else(|| msg(format!("no addresses for {}", target.host)))?;
        Ok(Some(SocketAddr::new(ip, target.port)))
    }

    fn leaf_domain_resolver(&self, leaf: &str) -> Option<common::DomainResolver> {
        if self.is_endpoint(leaf) {
            // endpoint_clone covers static + provider-injected
            // dynamic endpoints (131).
            return self
                .endpoint_clone(leaf)
                .and_then(|endpoint| endpoint.inner_domain_resolver().cloned());
        }
        match self.kind_clone(leaf) {
            Some(OutboundKind::Bridge {
                domain_resolver, ..
            }) => domain_resolver,
            Some(OutboundKind::Direct {
                domain_resolver, ..
            }) => domain_resolver,
            _ => None,
        }
    }

    /// Bridge local-destination check (protocol/bridge
    /// isLocalDestination): loopback/unspecified or any host
    /// interface address.
    fn is_local_destination(&self, dst: IpAddr) -> bool {
        if dst.is_loopback() || dst.is_unspecified() {
            return true;
        }
        let env = self.host().host_environment();
        env.interface_addresses.contains(&dst)
            || env
                .host_interfaces
                .iter()
                .flat_map(|(_, _, addrs)| addrs.iter())
                .any(|addr| *addr == dst)
    }

    /// Destination inside a TUN inbound's address range
    /// (direct isMyLoopbackAddress).
    fn in_tun_range(&self, dst: IpAddr) -> bool {
        self.options.inbounds.iter().any(|inbound| {
            let common::InboundKind::Tun(options) = &inbound.kind else {
                return false;
            };
            options.address.iter().any(|prefix| {
                let Some((addr, bits)) = prefix.split_once('/') else {
                    return false;
                };
                let (Ok(network), Ok(bits)) = (addr.parse::<IpAddr>(), bits.parse::<u32>()) else {
                    return false;
                };
                match (network, dst) {
                    (IpAddr::V4(network), IpAddr::V4(dst)) => {
                        bits == 0
                            || (bits <= 32
                                && (u32::from(network) >> (32 - bits))
                                    == (u32::from(dst) >> (32 - bits)))
                    }
                    (IpAddr::V6(network), IpAddr::V6(dst)) => {
                        bits == 0
                            || (bits <= 128
                                && (u128::from(network) >> (128 - bits))
                                    == (u128::from(dst) >> (128 - bits)))
                    }
                    _ => false,
                }
            })
        })
    }
}

/// UDP payload DNS shape (protocol marking only).
fn looks_like_dns_query(payload: &[u8]) -> bool {
    if payload.len() < 17 || payload[2] & 0x80 != 0 {
        return false;
    }
    let qd = u16::from_be_bytes([payload[4], payload[5]]);
    if qd == 0 || qd > 16 {
        return false;
    }
    let mut pos = 12usize;
    loop {
        if pos >= payload.len() {
            return false;
        }
        let len = payload[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > payload.len() {
            return false;
        }
        pos += len;
    }
    pos + 4 <= payload.len()
}
