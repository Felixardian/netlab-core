//! Tunnel data plane (official: `route/route.go`
//! routeConnection/routePacketConnection,
//! `protocol/tun/inbound.go` JudgeFlow handoff,
//! sing-tun `ping/destination.go`).
//!
//! Phase 3f: the `adapter::DialContext` data-plane
//! methods (judge_flow in `flow.rs`, dial_accepted /
//! udp_forward* / icmp_echo here) converge on
//! `adapter::TunnelDataPlane`, implemented by
//! [`TunnelManager`]; the engine's DialContext delegates
//! inside its per-box scope. GROUP_CHAIN scoping
//! (judge_flow / routed dials) and interrupt
//! registration keep their adapter semantics; routed and
//! accepted leaf dials cross the host contract because
//! TLS fragment/spoof wrapping, traffic tracking and
//! group interrupt wrapping are engine assembly.

use crate::manager::TunnelManager;
use adapter::{NatBehavior, ReplySink, RouteDecision};
use common::{BoxStream, CoreError, Target, UdpAddr};
use std::net::IpAddr;
use std::sync::Arc;

/// Pre-match handoff for an accepted UDP flow:
/// (leaf, matched rule, groups, target).
pub(crate) type AcceptedUdp = (String, Option<usize>, Vec<String>, Option<Target>);

impl TunnelManager {
    /// Dial an accepted TUN flow whose leaf pre-match
    /// already resolved (handoff: no second rule walk /
    /// group pick). `leaf: None` routes normally through
    /// the host dial.
    pub async fn dial_accepted(
        self: &Arc<Self>,
        target: &Target,
        leaf: Option<&str>,
        matched_rule: Option<usize>,
        groups: &[String],
    ) -> Result<BoxStream, CoreError> {
        let Some(leaf) = leaf else {
            return self.host().dial(target).await;
        };
        self.host()
            .accepted_dial_leaf(target, leaf, matched_rule, groups)
            .await
    }

    /// Forward one ICMP echo request towards `dst`
    /// through the routed outbound (official: sing-tun
    /// `ping/destination.go` via the direct outbound's
    /// ping socket). `Ok(None)` means no reply arrived —
    /// never a faked local reply.
    pub async fn icmp_echo(
        self: &Arc<Self>,
        inbound: &str,
        src: IpAddr,
        dst: IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let host = self.host();
        let target = Target {
            host: dst.to_string(),
            port: 0,
            network: "icmp".into(),
            inbound: inbound.to_string(),
            meta: common::TargetMeta {
                source_ip: Some(src),
                ..Default::default()
            },
        };
        let tag = match host.route(&target)? {
            RouteDecision::Outbound(tag) => tag,
            _ => return Ok(None),
        };
        let leaf = host.resolve_group_network(&tag, 0, "icmp")?;
        // Only a plain direct outbound carries ICMP (ping
        // socket, sing-tun ping/destination.go); a detour
        // or proxy/endpoint leaf cannot here, and no reply
        // is faked.
        if host.is_plain_direct(&leaf) {
            crate::ping::icmp_echo(src, dst, identifier, sequence, payload).await
        } else {
            self.log_tagged_lazy(
                common::LogLevel::Debug,
                &host.outbound_log_tag(&leaf),
                || {
                    format!(
                        "icmp echo {dst} via outbound {leaf}: not carried (direct only), dropped"
                    )
                },
            );
            Ok(None)
        }
    }

    /// Forward one client UDP packet through the NAT/session table
    /// (tun/socks inbounds). Route evaluation happens once per
    /// session, on its first destination.
    #[allow(clippy::too_many_arguments)]
    pub async fn udp_forward(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> Result<(), CoreError> {
        self.udp_forward_inner(
            inbound, src, dst, payload, None, timeout, mapping, filtering, nat_max, reply, None,
            None,
        )
        .await
    }

    /// `udp_forward` with the authenticated inbound user name
    /// recorded on the session target (metadata.User).
    #[allow(clippy::too_many_arguments)]
    pub async fn udp_forward_with_user(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&str>,
    ) -> Result<(), CoreError> {
        self.udp_forward_inner(
            inbound,
            src,
            dst,
            payload,
            None,
            timeout,
            mapping,
            filtering,
            nat_max,
            reply,
            None,
            user.map(str::to_string),
        )
        .await
    }

    /// Accepted TUN UDP packet with pre-match handoff.
    #[allow(clippy::too_many_arguments)]
    pub async fn udp_forward_accepted(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        route_timeout: Option<std::time::Duration>,
        tun_timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        leaf: Option<&str>,
        matched_rule: Option<usize>,
        groups: &[String],
        target: Option<&Target>,
    ) -> Result<(), CoreError> {
        let accepted = leaf.map(|leaf| {
            (
                leaf.to_string(),
                matched_rule,
                groups.to_vec(),
                target.cloned(),
            )
        });
        self.udp_forward_inner(
            inbound,
            src,
            dst,
            payload,
            route_timeout,
            tun_timeout,
            mapping,
            filtering,
            nat_max,
            reply,
            accepted,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn udp_forward_inner(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        dst: &UdpAddr,
        payload: &[u8],
        route_timeout: Option<std::time::Duration>,
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        accepted: Option<AcceptedUdp>,
        user: Option<String>,
    ) -> Result<(), CoreError> {
        // route/splice.go packetTimeout (B-T5): route-action
        // udp_timeout, else sniffed-protocol timeout, else
        // port-protocol timeout — capped by the inbound
        // session timeout, never overriding it.
        let route_target = Target {
            host: dst.host.clone(),
            port: dst.port,
            network: "udp".into(),
            inbound: inbound.to_string(),
            meta: common::TargetMeta {
                source_ip: Some(src.0),
                source_port: Some(src.1),
                user: user.clone(),
                auth_user: user.clone(),
                protocol: (dst.port == 53).then(|| "dns".to_string()),
                ..Default::default()
            },
        };
        // Only walk when some rule can set udp_timeout: a full
        // walk per packet would also double-count reject flood
        // triggers (listen_packet walks again for the session).
        let any_udp_timeout = self
            .options
            .route
            .rules
            .iter()
            .any(|rule| match rule.action() {
                common::RuleAction::Route { options, .. }
                | common::RuleAction::RouteOptions { options }
                | common::RuleAction::Bypass { options, .. } => options.udp_timeout.is_some(),
                _ => false,
            });
        let route_udp_timeout = route_timeout
            .filter(|timeout| !timeout.is_zero())
            .or_else(|| {
                (accepted.is_none() && any_udp_timeout)
                    .then(|| self.host().route_plan(&route_target, 0, false).ok())
                    .flatten()
                    .and_then(|plan| plan.options.udp_timeout)
                    .filter(|timeout| !timeout.is_zero())
            });
        let sniffed_protocol = accepted
            .as_ref()
            .and_then(|(_, _, _, target)| target.as_ref())
            .and_then(|target| target.meta.protocol.clone());
        let timeout = crate::udp::packet_timeout(
            route_udp_timeout,
            sniffed_protocol.as_deref(),
            dst.port,
            timeout,
        );
        let host = self.host();
        let inbound_owned = inbound.to_string();
        let dst_owned = dst.clone();
        self.udp_sessions
            .forward(
                inbound,
                src,
                dst,
                payload,
                timeout,
                mapping,
                filtering,
                nat_max,
                {
                    let reply = reply.clone();
                    move || reply.clone()
                },
                move || {
                    let host = host.clone();
                    let inbound_owned = inbound_owned.clone();
                    let dst_owned = dst_owned.clone();
                    let accepted = accepted.clone();
                    let user = user.clone();
                    async move {
                        let target = match accepted.as_ref().and_then(|accepted| accepted.3.clone())
                        {
                            Some(target) => target,
                            None => Target {
                                host: dst_owned.host.clone(),
                                port: dst_owned.port,
                                network: "udp".into(),
                                inbound: inbound_owned,
                                meta: common::TargetMeta {
                                    source_ip: Some(src.0),
                                    source_port: Some(src.1),
                                    user: user.clone(),
                                    auth_user: user.clone(),
                                    protocol: (dst_owned.port == 53).then(|| "dns".to_string()),
                                    ..Default::default()
                                },
                            },
                        };
                        match accepted {
                            Some((leaf, matched_rule, groups, _)) => {
                                host.accepted_listen_packet(&target, &leaf, matched_rule, &groups)
                                    .await
                            }
                            None => host.listen_packet(&target).await,
                        }
                    }
                },
            )
            .await
    }

    /// Batch variant of `udp_forward` for already-queued
    /// client packets of one session (inbound batch drain):
    /// session creation/timeout follow `udp_forward_inner`
    /// on the first destination, the send is one
    /// `send_batch` (sendmmsg/GSO on direct).
    #[allow(clippy::too_many_arguments)]
    pub async fn udp_forward_batch(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        packets: &[(UdpAddr, Vec<u8>)],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> Result<(), CoreError> {
        self.udp_forward_batch_with_user(
            inbound, src, packets, timeout, mapping, filtering, nat_max, reply, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn udp_forward_batch_with_user(
        self: &Arc<Self>,
        inbound: &str,
        src: (IpAddr, u16),
        packets: &[(UdpAddr, Vec<u8>)],
        timeout: std::time::Duration,
        mapping: adapter::NatBehavior,
        filtering: adapter::NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&str>,
    ) -> Result<(), CoreError> {
        let user = user.map(str::to_string);
        let Some((dst, _)) = packets.first() else {
            return Ok(());
        };
        // A route-action udp_timeout needs the per-packet
        // walk in udp_forward_inner; batch only the plain
        // path.
        let any_udp_timeout = self.options.route.rules.iter().any(|rule| {
            matches!(
                rule.action(),
                common::RuleAction::Route { options, .. }
                    | common::RuleAction::RouteOptions { options }
                    | common::RuleAction::Bypass { options, .. }
                    if options.udp_timeout.is_some()
            )
        });
        if any_udp_timeout {
            for (dst, payload) in packets {
                self.udp_forward_with_user(
                    inbound,
                    src,
                    dst,
                    payload,
                    timeout,
                    mapping,
                    filtering,
                    nat_max,
                    reply.clone(),
                    user.as_deref(),
                )
                .await?;
            }
            return Ok(());
        }
        let timeout = crate::udp::packet_timeout(None, None, dst.port, timeout);
        let host = self.host();
        let inbound_owned = inbound.to_string();
        let dst_owned = dst.clone();
        self.udp_sessions
            .forward_batch(
                inbound,
                src,
                packets,
                timeout,
                mapping,
                filtering,
                nat_max,
                {
                    let reply = reply.clone();
                    move || reply.clone()
                },
                move || {
                    let host = host.clone();
                    let inbound_owned = inbound_owned.clone();
                    let dst_owned = dst_owned.clone();
                    let user = user.clone();
                    async move {
                        let target = Target {
                            host: dst_owned.host.clone(),
                            port: dst_owned.port,
                            network: "udp".into(),
                            inbound: inbound_owned,
                            meta: common::TargetMeta {
                                source_ip: Some(src.0),
                                source_port: Some(src.1),
                                user: user.clone(),
                                auth_user: user.clone(),
                                protocol: (dst_owned.port == 53).then(|| "dns".to_string()),
                                ..Default::default()
                            },
                        };
                        host.listen_packet(&target).await
                    }
                },
            )
            .await
    }
}

/// `adapter::TunnelDataPlane` convergence (Phase 3f):
/// inherent manager methods above and in `flow.rs` are
/// the implementation; the engine DialContext delegates
/// through this trait.
impl adapter::TunnelDataPlane for TunnelManager {
    fn judge_flow<'a>(
        &'a self,
        request: &'a adapter::FlowJudgeRequest,
    ) -> adapter::BoxFuture<'a, Result<adapter::FlowVerdict, CoreError>> {
        Box::pin(async move {
            let manager = self.arc_self()?;
            manager.judge_flow(request).await
        })
    }
    fn dial_accepted<'a>(
        &'a self,
        target: &'a Target,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            let manager = self.arc_self()?;
            manager
                .dial_accepted(target, leaf, matched_rule, groups)
                .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        timeout: std::time::Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let manager = self.arc_self()?;
            manager
                .udp_forward(
                    inbound, src, dst, payload, timeout, mapping, filtering, nat_max, reply,
                )
                .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_with_user<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        timeout: std::time::Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&'a str>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let manager = self.arc_self()?;
            manager
                .udp_forward_with_user(
                    inbound, src, dst, payload, timeout, mapping, filtering, nat_max, reply, user,
                )
                .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_accepted<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        route_timeout: Option<std::time::Duration>,
        tun_timeout: std::time::Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
        target: Option<&'a Target>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let manager = self.arc_self()?;
            manager
                .udp_forward_accepted(
                    inbound,
                    src,
                    dst,
                    payload,
                    route_timeout,
                    tun_timeout,
                    mapping,
                    filtering,
                    nat_max,
                    reply,
                    leaf,
                    matched_rule,
                    groups,
                    target,
                )
                .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_batch<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        packets: &'a [(UdpAddr, Vec<u8>)],
        timeout: std::time::Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let manager = self.arc_self()?;
            manager
                .udp_forward_batch(
                    inbound, src, packets, timeout, mapping, filtering, nat_max, reply,
                )
                .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_batch_with_user<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        packets: &'a [(UdpAddr, Vec<u8>)],
        timeout: std::time::Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&'a str>,
    ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let manager = self.arc_self()?;
            manager
                .udp_forward_batch_with_user(
                    inbound, src, packets, timeout, mapping, filtering, nat_max, reply, user,
                )
                .await
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn icmp_echo<'a>(
        &'a self,
        inbound: &'a str,
        src: IpAddr,
        dst: IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
    ) -> adapter::BoxFuture<'a, Result<Option<Vec<u8>>, CoreError>> {
        Box::pin(async move {
            let manager = self.arc_self()?;
            manager
                .icmp_echo(inbound, src, dst, identifier, sequence, payload)
                .await
        })
    }
}
