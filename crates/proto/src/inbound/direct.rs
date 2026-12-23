//! Direct inbound (official: `protocol/direct/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::relay::{relay_routed, target_of};
use adapter::DialContext;
use common::BoxStream;
use common::CoreError;
use std::net::SocketAddr;
use std::sync::Arc;
// ---- direct inbound (protocol/direct/inbound.go) ----

pub async fn handle_direct(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    override_address: Option<String>,
    override_port: u16,
) -> Result<(), CoreError> {
    // Origin destination is the listen address the client dialed;
    // override replaces address and/or port (overrideOption 1/2/3).
    let local = match stream_local_addr(&stream) {
        Some(addr) => addr,
        None => source,
    };
    let host = override_address.unwrap_or_else(|| local.ip().to_string());
    let port = if override_port != 0 {
        override_port
    } else {
        local.port()
    };
    let target = target_of(tag, host, port, "tcp", Some(source), None);
    relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
}

fn stream_local_addr(_stream: &BoxStream) -> Option<SocketAddr> {
    // BoxStream erases the socket; engine passes the listen addr
    // via handle_direct_at when override is absent. This fallback
    // is only hit for fully-overridden destinations.
    None
}

pub async fn handle_direct_at(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    local: SocketAddr,
    override_address: Option<String>,
    override_port: u16,
) -> Result<(), CoreError> {
    let host = override_address.unwrap_or_else(|| local.ip().to_string());
    let port = if override_port != 0 {
        override_port
    } else {
        local.port()
    };
    let target = target_of(tag, host, port, "tcp", Some(source), None);
    relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
}
