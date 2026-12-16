//! Dial/route context handed to protocol implementations
//! (official: `adapter.Router`, `adapter.DNSRouter`,
//! `adapter.OutboundManager` as seen from `protocol/`).
//! The engine implements this; proto/endpoint only depend on
//! the trait, which breaks the engine<->proto cycle.

use crate::route::{NatBehavior, ReplySink, RouteDecision};
use common::{BoxStream, CoreError, Target, UdpAddr};
use option::Options;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait DialContext: Send + Sync {
    fn options(&self) -> &Options;
    fn resolve_domain<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<&'a str>,
        inbound: &'a str,
        tcp: bool,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, CoreError>>;
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    fn route(&self, target: &Target) -> Result<RouteDecision, CoreError>;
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
    /// Raw DNS wire query in, raw wire response out
    /// (official: `adapter.DNSRouter.Exchange`).
    fn dns_exchange_raw<'a>(
        &'a self,
        query: &'a [u8],
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>>;
    /// hijack-dns over TCP: length-framed queries on `stream`
    /// (official: `route/route.go` HijackDNS).
    fn handle_hijack_dns<'a>(
        &'a self,
        stream: BoxStream,
        inbound: &'a str,
    ) -> BoxFuture<'a, Result<(), CoreError>>;
}
