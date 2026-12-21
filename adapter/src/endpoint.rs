use crate::context::BoxFuture;
use crate::flow::FlowPort;
use crate::outbound::PacketConn;
use common::{BoxStream, CoreError};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Endpoint node as seen by the outbound graph
/// (official: `adapter.Endpoint`).
pub trait Endpoint: Send + Sync {
    fn dial_tcp<'a>(&'a self, dst: SocketAddr) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    fn listen_packet<'a>(&'a self) -> BoxFuture<'a, Result<PacketConn, CoreError>>;
    /// Packet-level L3 port for pre-match flow forwarding
    /// (adapter.FlowOutbound); `None` = L4 only, pre-match
    /// continues to the stack.
    fn flow_port(&self) -> Option<Arc<dyn FlowPort>> {
        None
    }
    /// Endpoint's own addresses (local-destination check in
    /// pre-match: traffic to them is local, never forwarded
    /// back into the endpoint).
    fn local_addresses(&self) -> Vec<IpAddr> {
        Vec::new()
    }
    /// Downcast hook for endpoint-specific surfaces (tailscale
    /// DNS transport / certificate provider resolve the
    /// concrete endpoint by tag, official
    /// `endpointManager.Get` + type assertion).
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
}
