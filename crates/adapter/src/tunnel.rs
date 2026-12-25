//! Tunnel boundary (official: `protocol/tun/inbound.go`
//! JudgeFlow, `route/route.go` PreMatch/routeConnection/
//! routePacketConnection, `common/trafficcontrol`,
//! `common/interrupt`, sing-tun flow dispatch/NAT as seen
//! from the assembled engine).
//!
//! Phase 3f:
//! the tunnel domain (UDP NAT/session table, JudgeFlow
//! pre-match, bridge backends, ICMP ping port, endpoint
//! lifecycle, TUN flow dispatch/NAT/stack) lives in
//! `crates/tunnel`. Two contracts cross this boundary:
//!
//! - [`TunnelDataPlane`]: the data-plane entry points the
//!   assembled engine exposes through
//!   [`crate::DialContext`] (`judge_flow` /
//!   `dial_accepted` / `udp_forward*` / `icmp_echo`),
//!   converged here so the tunnel manager implements one
//!   named contract and the engine's `DialContext` is a
//!   thin delegation. `GROUP_CHAIN` scoping and the
//!   exchange-dial depth guard keep their existing
//!   semantics (adapter::group / adapter::dns).
//! - [`TunnelContext`]: everything the tunnel domain
//!   needs back from the assembled engine that can be
//!   said with common/primitive types — route planning
//!   and resolve actions, FakeIP reverse mapping, packet
//!   sniffing, flow-tracker creation, group interrupt
//!   registration, routed/accepted leaf dials (TLS
//!   fragment/spoof wrapping, traffic tracking and group
//!   interrupt wrapping stay engine assembly), endpoint
//!   registry/status/broker records, auto-redirect
//!   listeners, logging and scope. The engine implements
//!   it; the tunnel crate depends only on the trait and
//!   never on engine/proto/endpoint/dns/group/route
//!   concrete implementations. Option-typed queries
//!   (outbound kind clones, dynamic endpoint clones, the
//!   concrete endpoint factory) are typed in the tunnel
//!   crate, which already carries the transitional
//!   option dependency (adapter sees no option types,
//!   Phase 1b; same split as dns/group/route).

use crate::context::{BoxFuture, DialContext};
use crate::endpoint::Endpoint;
use crate::flow::{FakeIpHold, FlowJudgeRequest, FlowTracker, FlowVerdict};
use crate::group::InterruptHandle;
use crate::outbound::PacketConn;
use crate::route::{NatBehavior, ReplySink, ResolveRequest, RouteDecision, RoutePlan};
use crate::vpn_auth::AuthChallengeBroker;
use common::{BoxStream, CoreError, HostEnvironment, LogLevel, Target, UdpAddr};
use std::net::IpAddr;
use std::sync::atomic::AtomicU8;
use std::sync::Arc;
use std::time::Duration;

/// Data-plane contract implemented by the tunnel domain
/// (Phase 3f). Signatures mirror the corresponding
/// [`DialContext`] methods exactly; the engine's
/// `DialContext` implementation delegates here inside
/// its per-box scope, so cancellation, error strings,
/// GROUP_CHAIN recording and interrupt registration are
/// unchanged from the former `impl Engine` data plane.
pub trait TunnelDataPlane: Send + Sync {
    /// Judge one TUN flow before it reaches the stack
    /// (protocol/tun/inbound.go JudgeFlow -> route
    /// PreMatch).
    fn judge_flow<'a>(
        &'a self,
        request: &'a FlowJudgeRequest,
    ) -> BoxFuture<'a, Result<FlowVerdict, CoreError>>;
    /// Dial an accepted flow whose leaf pre-match already
    /// resolved (handoff: no second rule walk / group
    /// pick). `leaf: None` routes normally.
    fn dial_accepted<'a>(
        &'a self,
        target: &'a Target,
        leaf: Option<&'a str>,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Forward one client UDP packet through the
    /// NAT/session table (tun/socks inbounds).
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
    /// `udp_forward` with the authenticated inbound user
    /// name recorded on the session target.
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
    ) -> BoxFuture<'a, Result<(), CoreError>>;
    /// Forward one accepted UDP packet whose leaf
    /// pre-match already resolved.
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
    ) -> BoxFuture<'a, Result<(), CoreError>>;
    /// Batch variant of `udp_forward` for already-queued
    /// client packets of one session.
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
    ) -> BoxFuture<'a, Result<(), CoreError>>;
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
    ) -> BoxFuture<'a, Result<(), CoreError>>;
    /// Forward one ICMP echo request through the routed
    /// outbound; `Ok(None)` = no reply (never faked).
    #[allow(clippy::too_many_arguments)]
    fn icmp_echo<'a>(
        &'a self,
        inbound: &'a str,
        src: IpAddr,
        dst: IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, CoreError>>;
}

/// Endpoint runtime status transition recorded by the
/// tunnel endpoint lifecycle (api Subscribe*Status
/// shapes, adapter/vpn.go); the engine stores it in its
/// service status table. Primitive form of the service
/// record, field-for-field.
#[derive(Debug, Clone, Default)]
pub struct EndpointStatus {
    pub state: String,
    pub error: String,
    pub last_error: String,
    pub connected_since: u64,
    /// Address prefixes in netip.Prefix.String form.
    pub addresses: Vec<String>,
    /// Negotiated general DNS resolver IPs (tunnelInfo.dns).
    pub dns: Vec<String>,
    pub mtu: u32,
}

/// One locked session over the engine-owned running
/// endpoint registry (the former `wg_clients` table).
/// The tunnel endpoint lifecycle holds the session
/// across endpoint construction exactly as the former
/// `impl Engine` code held the table lock, so concurrent
/// first dials of one tag construct once; dropping the
/// session releases the lock.
pub trait EndpointRegistrySession: Send {
    fn get(&self, tag: &str) -> Option<Arc<dyn Endpoint>>;
    fn insert(&mut self, tag: String, node: Arc<dyn Endpoint>);
    fn remove(&mut self, tag: &str);
    fn values(&self) -> Vec<Arc<dyn Endpoint>>;
}

/// Narrow host contract for the tunnel domain (Phase 3f
/// extraction), primitive-typed half. The engine
/// implements it; signatures and error strings preserve
/// the former `impl Engine` behavior.
pub trait TunnelContext: Send + Sync {
    /// This engine's per-box scope (certificate store +
    /// NTP clock), installed around tunnel entry points
    /// and carried into background loops.
    fn scope(&self) -> runtime::EngineScope;
    /// Shared logger (bridge backend construction).
    fn logger(&self) -> Arc<common::Logger>;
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
    /// Outbound logger tag (`outbound/<type>[<tag>]` form,
    /// provider-dynamic nodes included).
    fn outbound_log_tag(&self, tag: &str) -> String;
    /// The assembled engine as the data-plane context
    /// handed to TUN stacks and concrete endpoint
    /// constructors (official adapter.Router /
    /// OutboundManager surface).
    fn dial_context(&self) -> Result<Arc<dyn DialContext>, CoreError>;
    /// FakeIP reverse mapping: the domain a fake address
    /// was allocated for, if any.
    fn fakeip_reverse(&self, ip: IpAddr) -> Option<String>;
    /// FakeIP reverse mapping plus a durable-lease hold
    /// (batch 2 ownership): the returned opaque guard
    /// keeps the lease from being recycled while the
    /// flow lives; attach it to the flow verdict.
    /// `Ok(None)` = no mapping. The guard is None when
    /// no durable store is configured (ephemeral
    /// allocation). `Err` = the persisted mapping
    /// changed under the lookup (recycled/flushed); the
    /// flow must fail explicitly, not dial stale.
    fn fakeip_reverse_hold(
        &self,
        ip: IpAddr,
    ) -> Result<Option<(String, Option<FakeIpHold>)>, CoreError> {
        Ok(self.fakeip_reverse(ip).map(|domain| (domain, None)))
    }
    /// Walk route rules from `from_index` (route
    /// PreMatch / L4 plan; sniff/resolve pending actions
    /// returned, not executed).
    fn route_plan(
        &self,
        target: &Target,
        from_index: usize,
        allow_sniff: bool,
    ) -> Result<RoutePlan, CoreError>;
    /// Terminal route decision for a target (ICMP echo
    /// routing).
    fn route(&self, target: &Target) -> Result<RouteDecision, CoreError>;
    /// Execute a route resolve action against `target`
    /// (RouteActionResolve.Apply).
    fn apply_resolve<'a>(
        &'a self,
        target: &'a mut Target,
        request: &'a ResolveRequest,
    ) -> BoxFuture<'a, Result<(), CoreError>>;
    /// Promote route-only resolved addresses onto the
    /// target after the pre-match walk.
    fn promote_route_only_addresses(&self, target: &mut Target, plan: &RoutePlan);
    /// Sniff one UDP payload (protocol + domain), the
    /// packet sniffer surface of the inbound server.
    fn sniff_packet(&self, payload: &[u8], sniffers: &[String])
        -> (Option<String>, Option<String>);
    /// Host-environment values (interface addresses for
    /// the bridge local-destination check).
    fn host_environment(&self) -> HostEnvironment;
    /// Resolve a domain through the DNS router.
    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, CoreError>>;
    /// Create + register a flow tracker for a pre-match
    /// packet-forwarded flow (trafficcontrol counters and
    /// observability stay engine/service assembly; the
    /// connection record itself is tunnel state).
    fn new_flow_tracker(
        &self,
        target: &Target,
        leaf: &str,
        matched_rule: Option<usize>,
    ) -> Result<Arc<dyn FlowTracker>, CoreError>;
    /// Register a connection under the groups resolved
    /// along the way (common/interrupt); `None` when no
    /// group was resolved.
    fn register_group_connection(
        &self,
        groups: &[String],
        external: bool,
    ) -> Option<Arc<InterruptHandle>>;
    /// Resolve a selector/urltest/loadbalance group (or
    /// plain tag) to its current leaf for a network.
    fn resolve_group_network(
        &self,
        tag: &str,
        depth: usize,
        network: &str,
    ) -> Result<String, CoreError>;
    /// True when `tag` is a plain direct outbound with no
    /// detour (the only leaf that carries ICMP echo).
    fn is_plain_direct(&self, tag: &str) -> bool;
    /// Routed dial (dial_accepted with no pre-match
    /// leaf).
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Dial an accepted flow through its resolved leaf:
    /// route TLS fragment/spoof wrapping, leaf dial,
    /// traffic tracking and group interrupt wrapping stay
    /// engine assembly (tls/service/group domains).
    fn accepted_dial_leaf<'a>(
        &'a self,
        target: &'a Target,
        leaf: &'a str,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Open a routed UDP packet connection to `target`
    /// (route/route.go routePacketConnection).
    fn listen_packet<'a>(
        &'a self,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<PacketConn, CoreError>>;
    /// Listen packet for an accepted TUN UDP flow
    /// through its resolved leaf (tracking + group
    /// interrupt wrapping stay engine assembly).
    fn accepted_listen_packet<'a>(
        &'a self,
        target: &'a Target,
        leaf: &'a str,
        matched_rule: Option<usize>,
        groups: &'a [String],
    ) -> BoxFuture<'a, Result<PacketConn, CoreError>>;
    /// Lock the running-endpoint registry (see
    /// [`EndpointRegistrySession`]).
    fn lock_endpoint_registry<'a>(
        &'a self,
    ) -> BoxFuture<'a, Box<dyn EndpointRegistrySession + Send + 'a>>;
    /// Take the stale mark of a provider endpoint (its
    /// running node must be dropped before next use).
    fn take_stale_endpoint(&self, tag: &str) -> bool;
    /// Drop the concrete tailscale node cache entry for
    /// a stale endpoint.
    fn remove_tailscale_node(&self, tag: &str);
    /// Record an endpoint status transition.
    fn record_endpoint_status(&self, tag: &str, status: EndpointStatus);
    /// Register the interactive-auth broker of an async
    /// VPN endpoint.
    fn register_vpn_auth_broker(&self, tag: &str, broker: Arc<AuthChallengeBroker>);
    /// Drop the interactive-auth broker registration.
    fn remove_vpn_auth_broker(&self, tag: &str);
    /// True when `broker` is still the registered broker
    /// for `tag` (stale-generation guard).
    fn vpn_auth_broker_current(&self, tag: &str, broker: &Arc<AuthChallengeBroker>) -> bool;
    /// Reference-manager keep-idle policy for an endpoint
    /// at registration.
    fn endpoint_keep_idle(&self, tag: &str) -> bool;
    /// Reference manager re-evaluation (route/reference.go
    /// Start at StartStateStarted).
    fn update_references(&self);
    /// Resolve route_address_set / route_exclude_address_set
    /// tags against loaded rule-sets.
    fn route_address_set_prefixes(
        &self,
        include_tags: &[String],
        exclude_tags: &[String],
    ) -> Result<(Vec<String>, Vec<String>), CoreError>;
    /// Start the auto_redirect redirect listeners;
    /// returns the listener port.
    fn start_auto_redirect_listeners<'a>(
        &'a self,
        tag: &'a str,
        want_v6: bool,
        udp_timeout: Duration,
    ) -> BoxFuture<'a, Result<u16, CoreError>>;
    /// OOM-killer memory-pressure source shared with TUN
    /// stacks.
    fn oom_pressure(&self) -> Arc<AtomicU8>;
}
