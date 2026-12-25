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
//! engine_route.rs). Tunnel data plane (TUN JudgeFlow/
//! dispatch/NAT, UDP NAT/session table, bridge, ping,
//! endpoint lifecycle, connection statistics):
//! crates/tunnel (Phase 3f; engine assembly in
//! engine_tunnel.rs, proto keeps the TUN inbound thin
//! shell). Service runtimes, clash_api/cache_file/
//! NTP/v2ray_api/observability and certificate
//! providers, UI config-document transforms, CommandServer
//! ui_* diagnostics and host snapshots: crates/service
//! (Phase 3g-1/3g-2; engine assembly + host-hook registry
//! in engine_service.rs, contract records in
//! adapter::host). Group
//! selection switching
//! interrupts existing connections per common/interrupt
//! (internal always, external only with
//! interrupt_exist_connections).
//! Phase 3h convergence: platform residuals
//! (auto_redirect/linux_tun/netns operations/system_proxy/
//! neighbor lookup) live in crates/platform and the tor
//! outbound in crates/proto::outbound::tor; what remains
//! here is the composition root — Builder/Registry/DI
//! (engine_construct + the dial/packet leaf factories +
//! dynamic-node/endpoint registries), Instance state
//! (engine_state), Lifecycle/Reload/Shutdown orchestration
//! (engine_start/inbounds/netns latch) and the per-domain
//! context/host trait impls that inject each manager.
//! Deviation (explicit): detours pre-resolved outside dial_leaf
//! in the dns/group domains do not register for interruption.

pub mod inbounds;
mod netns;

pub use adapter::RouteDecision;

use adapter::{DialContext, PacketConn, ReplySink};
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use option::{InboundKind, Options, OutboundKind};
use proto::outbound::{
    anytls, cns, naive, protocol, quic, shadowtls, snell, ssh, udp as proto_udp, vmess,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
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
mod engine_memory;
mod engine_misc;
mod engine_packet;
mod engine_packet_leaf_inner;
mod engine_route;
mod engine_service;
mod engine_start;
mod engine_state;
mod engine_tailcat;
mod engine_traits;
mod engine_transport_dial;
mod engine_tunnel;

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
pub use engine_memory::*;
#[allow(unused_imports)]
pub use engine_misc::*;
#[allow(unused_imports)]
pub use engine_packet::*;
#[allow(unused_imports)]
pub use engine_packet_leaf_inner::*;
#[allow(unused_imports)]
pub use engine_route::*;
#[allow(unused_imports)]
pub use engine_service::*;
#[allow(unused_imports)]
pub use engine_start::*;
#[allow(unused_imports)]
pub use engine_state::*;
#[allow(unused_imports)]
pub use engine_traits::*;
#[allow(unused_imports)]
pub use engine_transport_dial::*;
#[allow(unused_imports)]
pub use engine_tunnel::*;

#[cfg(test)]
mod neighbor_tests;
