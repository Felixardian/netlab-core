//! Core trait definitions (official: `adapter/`).
//! Route/inbound/outbound/endpoint code depends only on these
//! traits, never on each other's concrete implementations.

pub mod context;
pub mod dns;
pub mod endpoint;
pub mod inbound;
pub mod outbound;
pub mod provider;
pub mod route;

pub use context::{BoxFuture, DialContext, HandleTcpResult};
pub use endpoint::Endpoint;
pub use inbound::{PacketChannel, TunPlatform};
pub use outbound::{channel_pair, DatagramTransport, PacketConn, PacketConnection};
pub use provider::ProviderMembers;
pub use route::{NatBehavior, ReplySink, RouteDecision, RoutePlan, SniffRequest};
