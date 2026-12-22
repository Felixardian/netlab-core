#![allow(deprecated)]
//! sing-box runtime core: outbound graph, route evaluation, mixed inbound.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Mixed inbound dispatch (SOCKS/HTTP on one port): `protocol/mixed/inbound.go`.
//! - Socks outbound handshake: `protocol/socks/outbound.go`.
//! - Selector default/selection semantics: `protocol/group/selector.go`.
//! - URLTest health checking: see crates/group/src/urltest.rs
//!   (`common/urltest/urltest.go`, `protocol/group/urltest.go`).
//! - Route rule matching order (first match wins, then final, then first
//!   outbound): `route/route.go`, `route/rule/`.
//! - Block outbound rejects dialing: `protocol/block/outbound.go`.
//!
//! DNS layer: crates/dns. Group selection, URLTest and
//! provider injection (SBR extension): crates/group
//! (Phase 3d; engine assembly in engine_group.rs). Route
//! matching, rule-sets, geo and the reference manager:
//! crates/route (Phase 3e; engine assembly in
//! engine_route.rs). TUN
//! inbound: see `tun.rs`. UDP data plane (packet
//! connections, NAT/session table, SOCKS5 UDP
//! ASSOCIATE): see `udp.rs`. Group selection switching
//! interrupts existing connections per common/interrupt
//! (internal always, external only with
//! interrupt_exist_connections).
//! Deviation (explicit): detours pre-resolved outside dial_leaf
//! in the dns/group domains do not register for interruption.

#[cfg(target_os = "linux")]
pub mod auto_redirect;
pub mod bbolt;
pub mod bridge;
pub mod cert_provider;
pub mod flow;
pub mod host;
pub mod inbounds;
#[cfg(target_os = "linux")]
pub mod linux_tun;
pub mod netns;
pub mod ping;
pub mod service_runtime;
pub mod services;
pub mod system_proxy;
pub mod tor;
pub mod udp;
pub mod ui_nodes;
pub mod ui_runtime;

pub use adapter::RouteDecision;

use adapter::{DialContext, PacketConn, ReplySink};
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use option::{InboundKind, Options, OutboundKind};
use proto::outbound::{
    anytls, cns, naive, protocol, quic, shadowtls, snell, ssh, udp as proto_udp, vmess,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Split into submodules below (move-only refactor); the
// glob re-exports keep every `crate::...` path unchanged.
mod engine_construct;
mod engine_dial;
mod engine_dial_leaf;
mod engine_dial_leaf_inner;
mod engine_dns;
mod engine_group;
mod engine_http_dial;
mod engine_http_manager;
mod engine_misc;
mod engine_packet;
mod engine_packet_leaf_inner;
mod engine_route;
mod engine_start;
mod engine_state;
mod engine_traits;
mod engine_transport_dial;
mod engine_tun_endpoint;

#[allow(unused_imports)]
pub use engine_construct::*;
#[allow(unused_imports)]
pub use engine_dial::*;
#[allow(unused_imports)]
pub use engine_dial_leaf::*;
#[allow(unused_imports)]
pub use engine_dial_leaf_inner::*;
#[allow(unused_imports)]
pub use engine_group::*;
#[allow(unused_imports)]
pub use engine_http_dial::*;
#[allow(unused_imports)]
pub use engine_http_manager::*;
#[allow(unused_imports)]
pub use engine_misc::*;
#[allow(unused_imports)]
pub use engine_packet::*;
#[allow(unused_imports)]
pub use engine_packet_leaf_inner::*;
#[allow(unused_imports)]
pub use engine_route::*;
#[allow(unused_imports)]
pub use engine_start::*;
#[allow(unused_imports)]
pub use engine_state::*;
#[allow(unused_imports)]
pub use engine_traits::*;
#[allow(unused_imports)]
pub use engine_transport_dial::*;
#[allow(unused_imports)]
pub use engine_tun_endpoint::*;

#[cfg(test)]
mod neighbor_tests;
