use crate::context::BoxFuture;
use crate::outbound::PacketConn;
use common::{BoxStream, CoreError};
use std::net::SocketAddr;

/// Endpoint node as seen by the outbound graph
/// (official: `adapter.Endpoint`).
pub trait Endpoint: Send + Sync {
    fn dial_tcp<'a>(&'a self, dst: SocketAddr) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    fn listen_packet<'a>(&'a self) -> BoxFuture<'a, Result<PacketConn, CoreError>>;
}
