//! Split from `socket.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

tokio::task_local! {
    static CURRENT_DIALER: DialerOptions;
}

/// Run `future` with `options` as the egress dialer options.
/// The scope is unconditional: an empty `options` must clear any
/// outer task-local (e.g. a DNS remote server or detour leaf with
/// no dialer fields of its own must not inherit the dialing
/// node's bind_interface/network_type/routing_mark).
pub async fn with_dialer_options<F: std::future::Future>(
    options: DialerOptions,
    future: F,
) -> F::Output {
    CURRENT_DIALER.scope(options, future).await
}

pub fn current_dialer_options() -> DialerOptions {
    CURRENT_DIALER.try_with(|o| o.clone()).unwrap_or_default()
}

/// Route-action dialer override (adapter.InboundContext
/// NetworkStrategy/FallbackDelay from route/route-options/
/// bypass actions): wins over the outbound's own dialer fields
/// and route.default_* for this connection only.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RouteDialerOverride {
    pub network_strategy: Option<String>,
    pub fallback_delay: Option<Duration>,
}

tokio::task_local! {
    static ROUTE_DIALER_OVERRIDE: RouteDialerOverride;
}

pub async fn with_route_dialer_override<F: std::future::Future>(
    route_override: RouteDialerOverride,
    future: F,
) -> F::Output {
    ROUTE_DIALER_OVERRIDE.scope(route_override, future).await
}

pub fn current_route_dialer_override() -> RouteDialerOverride {
    ROUTE_DIALER_OVERRIDE
        .try_with(|o| o.clone())
        .unwrap_or_default()
}

tokio::task_local! {
    static UDP_CONNECT: bool;
}

/// Route-options `udp_connect` (adapter.InboundContext
/// UDPConnect, route/conn.go NewPacketConnection): the
/// packet connection is dialed connected to the destination
/// instead of listened unconnected. Scoped by the engine
/// around the outbound leaf creation so the direct leaf can
/// connect its socket; the engine also pins the returned
/// packet conn to the destination for protocol outbounds.
pub async fn with_udp_connect<F: std::future::Future>(enabled: bool, future: F) -> F::Output {
    UDP_CONNECT.scope(enabled, future).await
}

pub fn current_udp_connect() -> bool {
    UDP_CONNECT.try_with(|enabled| *enabled).unwrap_or(false)
}

tokio::task_local! {
    static ROUTE_DESTINATION_IPS: Vec<std::net::IpAddr>;
}

/// 141: route `resolve` action result for a UDP packet
/// connection, scoped around leaf creation so the direct
/// leaf uses the explicitly resolved addresses instead of
/// re-resolving through its own/default resolver.
pub async fn with_route_destination_ips<F: std::future::Future>(
    ips: Vec<std::net::IpAddr>,
    future: F,
) -> F::Output {
    ROUTE_DESTINATION_IPS.scope(ips, future).await
}

pub fn current_route_destination_ips() -> Vec<std::net::IpAddr> {
    ROUTE_DESTINATION_IPS
        .try_with(|ips| ips.clone())
        .unwrap_or_default()
}
