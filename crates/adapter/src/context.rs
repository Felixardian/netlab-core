//! Dial/route context handed to protocol implementations
//! (official: `adapter.Router`, `adapter.DNSRouter`,
//! `adapter.OutboundManager` as seen from `protocol/`).
//! The engine implements this; proto/endpoint only depend on
//! the trait, which breaks the engine<->proto cycle.

use crate::flow::{FlowJudgeRequest, FlowVerdict};
use crate::route::{NatBehavior, ReplySink, RouteDecision, RoutePlan};
use common::{BoxStream, CoreError, LogLevel, Target, UdpAddr};
use std::net::IpAddr;
use std::time::Duration;

pub use common::BoxFuture;

/// Runtime view of a resolved http_client (Phase 1b narrow
/// interface): the engine converts its option::HttpClient
/// into this stable type; adapter never sees option types.
/// Fields are exactly what data-plane consumers (realm
/// control HTTP) need.
#[derive(Debug, Clone, Default)]
pub struct ResolvedHttpClient {
    pub tag: String,
    pub engine: Option<String>,
    pub version: i64,
    pub disable_version_fallback: bool,
    pub headers: Vec<(String, String)>,
    pub tls: Option<common::TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<common::DomainResolver>,
    pub dialer: common::DialerOptions,
}

pub trait DialContext: Send + Sync {
    fn forwarded_policy(&self) -> common::XForwardedForOptions {
        common::XForwardedForOptions::default()
    }
    /// One cache per engine. Stateless test dialers have no inbound service.
    fn inbound_replay(&self) -> Option<&InboundReplay> {
        None
    }

    /// route.default_domain_resolver as a narrow value
    /// (Phase 1b: replaces options()).
    fn default_domain_resolver(&self) -> Option<common::DomainResolver> {
        None
    }
    /// Look up a named http_client as a runtime value.
    fn http_client_by_tag(&self, _tag: &str) -> Option<ResolvedHttpClient> {
        None
    }
    /// Validate a resolved http_client's detour / domain
    /// resolver references against the config (engine side;
    /// error strings unchanged from the former proto check).
    fn validate_http_client(&self, _client: &ResolvedHttpClient) -> Result<(), CoreError> {
        Ok(())
    }
    /// True when `tag` is an empty direct outbound (detour
    /// to it is meaningless, common/dialer/detour.go).
    fn detour_is_empty_direct(&self, _tag: &str) -> bool {
        false
    }
    /// This engine's per-box scope (certificate store +
    /// NTP TimeService, box.go context registrations).
    /// Long-lived components started with this context
    /// capture it so their dials/verifications keep using
    /// their own engine's store and clock. `None` = no
    /// engine (system roots / system clock).
    fn engine_scope(&self) -> Option<runtime::EngineScope> {
        None
    }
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
    /// Tagged log point (official logFactory.NewLogger(tag):
    /// subsystem loggers carry tags like `dns`, `router`,
    /// `inbound/<type>[<tag>]`). The default routes through
    /// the shared logger when one is exposed, else falls
    /// back to the untagged log with the tag prefixed.
    fn log_tagged(&self, level: LogLevel, tag: &str, message: String) {
        match self.logger() {
            Some(logger) => logger.log_tagged(level, tag, message),
            None => self.log(level, format!("{tag}: {message}")),
        }
    }
    /// True when an entry at `level` would be emitted
    /// somewhere; lazy call sites check before formatting.
    fn log_enabled(&self, level: LogLevel) -> bool {
        match self.logger() {
            Some(logger) => logger.would_log(level),
            None => true,
        }
    }
    /// Filter first, format only when emitted.
    fn log_tagged_lazy(&self, level: LogLevel, tag: &str, message: &dyn Fn() -> String) {
        if self.log_enabled(level) {
            self.log_tagged(level, tag, message());
        }
    }
    /// Untagged `log_tagged_lazy`.
    fn log_lazy(&self, level: LogLevel, message: &dyn Fn() -> String) {
        if self.log_enabled(level) {
            self.log(level, message());
        }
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
    /// Resolve the server of a ResolverOnDetour dialer. Never substitute
    /// these addresses for the application destination or TLS name.
    fn resolve_server<'a>(
        &'a self,
        host: &'a str,
        resolver: Option<&'a common::DomainResolver>,
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
        Box::pin(async move {
            if let Ok(ip) = host.parse() {
                return Ok(vec![ip]);
            }
            let default = self.default_domain_resolver();
            let r = resolver.or(default.as_ref());
            self.resolve_domain(
                host,
                r.and_then(|r| r.server_tag()),
                r.and_then(|r| r.strategy.as_deref()),
                inbound,
                true,
            )
            .await
        })
    }

    /// Validate the reference as named, before resolving a selector. Direct
    /// members of a named group remain legal (common/dialer/detour.go).
    fn check_detour(&self, tag: &str) -> Result<(), CoreError> {
        if self.detour_is_empty_direct(tag) {
            return Err(common::msg(
                "detour to an empty direct outbound makes no sense",
            ));
        }
        Ok(())
    }

    /// Endpoint underlay, including WireGuard initial bind and rebind.
    fn listen_packet_detour<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<crate::outbound::PacketConn, CoreError>> {
        Box::pin(async move {
            self.check_detour(tag)?;
            let leaf = self.resolve_group_network(tag, 0, "udp")?;
            self.listen_packet_leaf(&leaf, dst, inbound, 0).await
        })
    }

    /// common/dialer/resolve.go: serial candidates through the same named
    /// detour. An exhausted or failed lookup must never trigger a direct dial.
    fn dial_resolved_server<'a>(
        &'a self,
        detour: Option<&'a str>,
        resolver: Option<&'a common::DomainResolver>,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            if common::is_ip(&target.host) || (detour.is_none() && resolver.is_none()) {
                return self.dial_detour(detour, target).await;
            }
            let ips = self
                .resolve_server(&target.host, resolver, &target.inbound)
                .await?;
            let mut errors = Vec::new();
            for ip in ips {
                let hop = Target {
                    host: ip.to_string(),
                    ..target.clone()
                };
                match self.dial_detour(detour, &hop).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => errors.push(error),
                }
            }
            Err(common::error::dial_errors(errors))
        })
    }
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Consume the terminal plan for an already rewritten target.
    /// Detour and test contexts can continue using their own dialer.
    fn dial_planned<'a>(
        &'a self,
        target: &'a Target,
        _plan: RoutePlan,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>> {
        self.dial(target)
    }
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
    /// Execute a pending TCP route action with all of its DNS options.
    /// Contexts returning terminal plans never need this operation.
    fn apply_route_resolve<'a>(
        &'a self,
        _target: &'a mut Target,
        _request: &'a crate::ResolveRequest,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async { Err(common::msg("route resolve unsupported by dial context")) })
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
    /// Forward a batch of already-queued UDP packets for
    /// one session (batch drain at the inbound; direct
    /// conns write one sendmmsg/GSO batch). Default:
    /// per-packet forward.
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_batch<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        packets: &'a [(UdpAddr, Vec<u8>)],
        timeout: Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            for (dst, payload) in packets {
                self.udp_forward(
                    inbound,
                    src,
                    dst,
                    payload,
                    timeout,
                    mapping,
                    filtering,
                    nat_max,
                    reply.clone(),
                )
                .await?;
            }
            Ok(())
        })
    }
    /// `udp_forward` carrying the authenticated inbound user
    /// name (metadata.User/AuthUser on the session target, for
    /// v2ray stats and user/auth_user route items). Default:
    /// drop the name (mock contexts).
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_with_user<'a>(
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
        user: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        let _ = user;
        self.udp_forward(
            inbound, src, dst, payload, timeout, mapping, filtering, nat_max, reply,
        )
    }
    /// Batch variant of `udp_forward_with_user`.
    #[allow(clippy::too_many_arguments)]
    fn udp_forward_batch_with_user<'a>(
        &'a self,
        inbound: &'a str,
        src: (IpAddr, u16),
        packets: &'a [(UdpAddr, Vec<u8>)],
        timeout: Duration,
        mapping: NatBehavior,
        filtering: NatBehavior,
        nat_max: u32,
        reply: ReplySink,
        user: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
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
                    user,
                )
                .await?;
            }
            Ok(())
        })
    }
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
    fn dns_exchange_for_flow<'a>(
        &'a self,
        query: &'a [u8],
        flow: &'a Target,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        self.dns_exchange_raw(query, &flow.inbound)
    }
    /// Worst-case bound for one hijacked DNS exchange, derived
    /// from the configured DNS timeout / rule action timeouts.
    /// The tun hijack outer timeout must be at least this (it
    /// previously hardcoded 5s, below the 10s default DNS
    /// timeout, so slow-but-alive exchanges were cut early).
    fn dns_hijack_timeout(&self) -> Duration {
        Duration::from_secs(35)
    }
    /// reverse_mapping lookup (dns.reverse_mapping): domain
    /// last seen resolving to this IP.
    fn reverse_domain(&self, ip: std::net::IpAddr) -> Option<String> {
        let _ = ip;
        None
    }
    fn handle_hijack_dns_for_flow<'a>(
        &'a self,
        stream: BoxStream,
        flow: &'a Target,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        self.handle_hijack_dns(stream, &flow.inbound)
    }
    /// hijack-dns over TCP: length-framed queries on `stream`
    /// (official: `route/route.go` HijackDNS).
    fn handle_hijack_dns<'a>(
        &'a self,
        stream: BoxStream,
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<(), CoreError>>;
}

/// Narrow host contract for the http-client domain:
/// everything `common/httpclient` needs from the
/// assembled engine — detour/default-outbound resolution,
/// leaf dials (TCP + packet for HTTP/3), DNS resolution,
/// logging, and config-reference existence queries for
/// manager validation. The engine implements this; the
/// http-client crate depends only on the trait and never
/// on the engine. Signatures use common/primitive types
/// only (adapter sees no option types, Phase 1b).
pub trait HttpClientContext: Send + Sync {
    /// Default outbound tag (adapter/outbound manager
    /// Default(): route.final, else the first outbound,
    /// else the implicit direct outbound).
    fn default_outbound_tag(&self) -> String;
    /// Resolve a selector/urltest/loadbalance group (or a
    /// plain outbound/endpoint tag) to its current leaf,
    /// TCP network, depth 0.
    fn resolve_group(&self, tag: &str) -> Result<String, CoreError>;
    /// True when `tag` names a dialable outbound (static,
    /// provider-dynamic, Compatible, implicit direct) or
    /// an endpoint (static or provider-dynamic).
    fn outbound_or_endpoint_exists(&self, tag: &str) -> bool;
    /// True when `tag` is an empty direct outbound for
    /// http_client detour purposes (common/dialer/detour.go
    /// and protocol/direct IsEmpty): no inner detour, no
    /// proxy protocol, empty domain resolver, empty dialer
    /// options and network list. Distinct from
    /// DialContext::detour_is_empty_direct (realm), which
    /// does not check proxy_protocol; the two checks keep
    /// their existing, different semantics.
    fn http_detour_is_empty_direct(&self, tag: &str) -> bool;
    /// Manager validation query: a configured http_client
    /// detour reference is known (static outbound/endpoint
    /// tag, provider node prefix, Compatible with
    /// providers, or implicit direct with no outbounds).
    fn http_detour_known(&self, detour: &str) -> bool;
    /// Manager validation query: a configured DNS server
    /// tag exists.
    fn dns_server_known(&self, tag: &str) -> bool;
    /// route.default_domain_resolver as a narrow value.
    fn default_domain_resolver(&self) -> Option<common::DomainResolver>;
    /// Tagged log point (logFactory.NewLogger(tag)).
    fn log_tagged(&self, level: LogLevel, tag: &str, message: String);
    /// True when an entry at `level` would be emitted
    /// somewhere; lazy call sites check before formatting.
    fn log_enabled(&self, level: LogLevel) -> bool {
        let _ = level;
        true
    }
    /// Filter first, format only when emitted.
    fn log_tagged_lazy(&self, level: LogLevel, tag: &str, message: &dyn Fn() -> String) {
        if self.log_enabled(level) {
            self.log_tagged(level, tag, message());
        }
    }
    /// Resolve a host through the DNS router (empty
    /// inbound, TCP strategy semantics as passed).
    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, CoreError>>;
    /// Dial TCP through a resolved leaf outbound/endpoint
    /// (depth 0; group-chain interrupt registration and
    /// exchange-dial guarding stay engine-side).
    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Open a packet connection through a resolved leaf
    /// (HTTP/3 detour; empty inbound, depth 0).
    fn listen_packet_leaf<'a>(
        &'a self,
        tag: &'a str,
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<crate::outbound::PacketConn, CoreError>>;
}

// sing/common/replay.SimpleFilter. Keep one time window per listener.
// Only decoded VMess IDs and SS2022 salts are stored, never credentials.
#[derive(Default)]
pub struct InboundReplay(std::sync::Mutex<std::collections::HashMap<String, ReplayWindow>>);

#[derive(Default)]
struct ReplayWindow {
    seen: std::collections::HashSet<Vec<u8>>,
    order: std::collections::VecDeque<(std::time::Instant, Vec<u8>)>,
}

impl InboundReplay {
    pub fn check(&self, tag: &str, id: &[u8], ttl: std::time::Duration) -> bool {
        let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let window = map.entry(tag.to_owned()).or_default();
        window.insert(id, ttl, std::time::Instant::now())
    }
}
impl ReplayWindow {
    fn insert(&mut self, id: &[u8], ttl: std::time::Duration, now: std::time::Instant) -> bool {
        while self
            .order
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > ttl)
        {
            if let Some((_, old)) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        if self.seen.contains(id) {
            return false;
        }
        self.seen.insert(id.to_vec());
        self.order.push_back((now, id.to_vec()));
        true
    }
}
#[cfg(test)]
mod inbound_replay_tests {
    use super::*;
    use std::time::{Duration, Instant};
    #[test]
    fn expires_only_after_window_and_isolates_tags() {
        for seconds in [60, 120] {
            let t = Instant::now();
            let ttl = Duration::from_secs(seconds);
            let mut w = ReplayWindow::default();
            assert!(w.insert(&[1; 16], ttl, t));
            assert!(!w.insert(&[1; 16], ttl, t + ttl));
            assert!(w.insert(&[1; 16], ttl, t + ttl + Duration::from_nanos(1)));
            let r = InboundReplay::default();
            assert!(r.check("a", &[2; 16], ttl));
            assert!(!r.check("a", &[2; 16], ttl));
            assert!(r.check("b", &[2; 16], ttl));
        }
    }
}
