//! Dial/route context handed to protocol implementations
//! (official: `adapter.Router`, `adapter.DNSRouter`,
//! `adapter.OutboundManager` as seen from `protocol/`).
//! The engine implements this; proto/endpoint only depend on
//! the trait, which breaks the engine<->proto cycle.

use crate::flow::{FlowJudgeRequest, FlowVerdict};
use crate::route::{NatBehavior, ReplySink, RouteDecision, RoutePlan};
use common::{BoxStream, CoreError, LogLevel, Target, UdpAddr};
use option::Options;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Result of the processing hook: `None` = consumed, `Some` =
/// stream + buffered prefix handed back to the caller.
pub type HandleTcpResult = Result<Option<(common::BoxStream, Vec<u8>)>, CoreError>;

pub trait DialContext: Send + Sync {
    fn options(&self) -> &Options;
    /// Inbound multiplex options for `tag`
    /// (common/mux/router.go): Some((padding, brutal
    /// (up_mbps, down_mbps))) when the inbound has multiplex
    /// enabled, None otherwise.
    fn mux_inbound_options(&self, tag: &str) -> Option<(bool, Option<(i64, i64)>)> {
        let _ = tag;
        None
    }
    /// Data-plane log point (official log.ContextLogger): dial /
    /// DNS / packet failures must not be silently swallowed.
    fn log(&self, level: LogLevel, message: String) {
        let _ = (level, message);
    }
    /// Shared logger for long-lived data-plane components
    /// (brutal_debug sender stats).
    fn logger(&self) -> Option<std::sync::Arc<common::Logger>> {
        None
    }
    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, CoreError>>;
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Dial through a named detour outbound/endpoint (official
    /// `DialerOptions.Detour`); `None` dials directly.
    fn dial_detour<'a>(
        &'a self,
        detour: Option<&'a str>,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>> {
        let _ = detour;
        self.dial(target)
    }
    fn route(&self, target: &Target) -> Result<RouteDecision, CoreError>;
    /// Walk route rules from `from_index`; when `allow_sniff` and
    /// a sniff action matches first, return it as pending instead
    /// of a terminal decision.
    fn route_plan(
        &self,
        target: &Target,
        from_index: usize,
        allow_sniff: bool,
    ) -> Result<RoutePlan, CoreError> {
        let _ = (from_index, allow_sniff);
        Ok(RoutePlan::terminal(self.route(target)?))
    }
    /// Judge one TUN flow before it reaches the stack
    /// (protocol/tun/inbound.go JudgeFlow -> route PreMatch):
    /// reject/drop/hijack-dns verdicts, packet-forward verdicts
    /// for flow outbounds (bridge/endpoint/direct-ICMP), bypass,
    /// or accept into the L4 stack. Default: accept everything
    /// (hosts without a router pre-match).
    fn judge_flow<'a>(
        &'a self,
        request: &'a FlowJudgeRequest,
    ) -> BoxFuture<'a, Result<FlowVerdict, CoreError>> {
        let _ = request;
        Box::pin(async { Ok(FlowVerdict::accept()) })
    }
    /// Dial an accepted flow whose leaf pre-match already
    /// resolved (handoff: no second rule walk / group pick).
    /// `leaf: None` routes normally.
    fn dial_accepted<'a>(
        &'a self,
        target: &'a Target,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>> {
        let _ = (leaf, matched_rule, groups);
        self.dial(target)
    }
    /// Forward one accepted UDP packet whose leaf pre-match
    /// already resolved. Default ignores the handoff.
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_accepted<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        route_timeout: Option<Duration>,
        tun_timeout: Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
        target: Option<&'a Target>,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        let _ = (leaf, matched_rule, groups, target);
        let _ = route_timeout;
        self.udp_forward(
            inbound,
            src,
            dst,
            payload,
            tun_timeout,
            mapping,
            filtering,
            nat_max,
            reply,
        )
    }
    fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError>;
    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
        depth: usize,
    ) -> BoxFuture<'a, Result<crate::outbound::PacketConn, CoreError>>;
    #[allow(clippy::too_many_arguments)]
    fn udp_forward<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        dst: &'a UdpAddr,
        payload: &'a [u8],
        timeout: Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> BoxFuture<'a, Result<(), CoreError>>;
    /// Forward one ICMP echo request towards `dst` through the
    /// routed outbound (official: sing-tun `ping/destination.go`
    /// via the direct outbound's ping socket; proxy outbounds
    /// carry it as a packet connection where supported).
    /// `Ok(Some(reply_packet))` is a complete IP packet back to
    /// `src`; `Ok(None)` means no reply arrived (timeout or the
    /// outbound cannot carry ICMP) — the caller must not fake a
    /// local reply. Default: unsupported.
    fn icmp_echo<'a>(
        &'a self,
        inbound: &'a str,
        src: IpAddr,
        dst: IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, CoreError>> {
        let _ = (inbound, src, dst, identifier, sequence, payload);
        Box::pin(async { Ok(None) })
    }
    /// Raw DNS wire query in, raw wire response out
    /// (official: `adapter.DNSRouter.Exchange`).
    fn dns_exchange_raw<'a>(
        &'a self,
        query: &'a [u8],
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>>;
    /// Worst-case bound for one hijacked DNS exchange, derived
    /// from the configured DNS timeout / rule action timeouts.
    /// The tun hijack outer timeout must be at least this (it
    /// previously hardcoded 5s, below the 10s default DNS
    /// timeout, so slow-but-alive exchanges were cut early).
    fn dns_hijack_timeout(&self) -> Duration {
        Duration::from_secs(35)
    }
    /// SBR deep processing (MitM/rewrite/scripts) route-layer
    /// hook (`route/sbr_httpdebug.go`). `prefix` carries bytes
    /// the inbound already read. Returns None when the
    /// connection was consumed, or the stream + buffered prefix
    /// back for the caller to dial/copy itself.
    /// Whether deep processing may consume this connection
    /// (inbounds reply success early only then, preserving
    /// dial-failure reply codes otherwise).
    /// reverse_mapping lookup (dns.reverse_mapping): domain
    /// last seen resolving to this IP.
    fn reverse_domain(&self, ip: std::net::IpAddr) -> Option<String> {
        let _ = ip;
        None
    }
    fn processing_wants(&self, target: &Target) -> bool {
        let _ = target;
        false
    }
    fn handle_tcp<'a>(
        &'a self,
        stream: common::BoxStream,
        target: &'a Target,
        prefix: Vec<u8>,
    ) -> BoxFuture<'a, HandleTcpResult> {
        Box::pin(async move {
            let _ = target;
            Ok(Some((stream, prefix)))
        })
    }
    /// hijack-dns over TCP: length-framed queries on `stream`
    /// (official: `route/route.go` HijackDNS).
    fn handle_hijack_dns<'a>(
        &'a self,
        stream: BoxStream,
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<(), CoreError>>;
}
