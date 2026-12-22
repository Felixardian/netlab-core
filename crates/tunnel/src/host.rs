//! Host contract for the tunnel domain (Phase 3f,
//! docs/architecture-phase3-audit.md §4/§5.2).
//!
//! The primitive-typed half (route planning, FakeIP
//! reverse mapping, sniffing, flow-tracker creation,
//! group interrupt registration, routed/accepted leaf
//! dials, endpoint registry/status/broker records,
//! auto-redirect listeners, logging, scope) is
//! `adapter::TunnelContext`; this trait adds the queries
//! and factory typed in configuration types — outbound
//! kind clones, provider-dynamic endpoint/bridge clones,
//! and concrete endpoint construction. It is typed here
//! because the tunnel crate already carries the
//! transitional option dependency and adapter must not
//! depend on option (Phase 1b; same split as the
//! dns/group/route domains). The engine implements it
//! and injects itself weakly at assembly; the tunnel
//! domain never depends on the engine and never holds
//! its state, and never depends on
//! proto/endpoint/dns/group/route concrete
//! implementations — concrete endpoints are built by
//! the engine factory behind this contract, exactly as
//! provider dynamic nodes are built behind the group
//! domain's factory (Phase 3d).

use adapter::BoxFuture;
use common::CoreError;
use option::{Endpoint, EndpointKind, OutboundKind};
use std::sync::Arc;

/// One concrete endpoint built by the engine factory:
/// the node plus its status addresses/MTU for the api
/// Subscribe*Status record.
pub type BuiltEndpoint = (Arc<dyn adapter::Endpoint>, Vec<String>, u32);

/// Narrow host contract for the tunnel domain: the
/// adapter primitive half plus the configuration-typed
/// queries and endpoint factory. The engine implements
/// it; signatures and error strings preserve the former
/// `impl Engine` behavior.
pub trait TunnelHost: adapter::TunnelContext {
    /// Outbound kind by tag: static, provider-dynamic,
    /// implicit Compatible/direct; `None` when unknown.
    fn kind_clone(&self, tag: &str) -> Option<OutboundKind>;
    /// Provider-injected dynamic endpoint by tag.
    fn dynamic_endpoint_clone(&self, tag: &str) -> Option<Endpoint>;
    /// True when a provider-injected dynamic endpoint
    /// with this tag is installed.
    fn dynamic_endpoint_exists(&self, tag: &str) -> bool;
    /// Provider-injected dynamic endpoint tags
    /// (start_endpoints sorts them, as before).
    fn dynamic_endpoint_tags(&self) -> Vec<String>;
    /// Provider-injected dynamic bridge outbounds, in
    /// registry iteration order (start_bridges appends
    /// them after the static bridges, as before).
    fn dynamic_bridge_outbounds(&self) -> Vec<(String, OutboundKind)>;
    /// Synchronous validation of an async VPN client
    /// endpoint (openconnect/openvpn-client): validation
    /// errors fail endpoint_node synchronously, the
    /// connect/auth loop then runs in the background.
    fn validate_async_vpn(&self, tag: &str, endpoint: &Endpoint) -> Result<(), CoreError>;
    /// Start an async VPN client endpoint's
    /// connect/auth loop (background task body; the
    /// placeholder/broker/status lifecycle stays in the
    /// tunnel domain).
    fn start_async_vpn<'a>(
        &'a self,
        tag: String,
        kind: EndpointKind,
        broker: Arc<adapter::AuthChallengeBroker>,
    ) -> BoxFuture<'a, Result<BuiltEndpoint, CoreError>>;
    /// Build and start one concrete endpoint
    /// (wireguard/masque/openvpn/openconnect/ikev2/sstp/
    /// tailscale) through the endpoint crate; the
    /// registry/status/keep-idle lifecycle stays in the
    /// tunnel domain.
    fn build_endpoint<'a>(
        &'a self,
        tag: &'a str,
        endpoint: &'a Endpoint,
    ) -> BoxFuture<'a, Result<BuiltEndpoint, CoreError>>;
}
