//! Service runtimes (official: `service/` + `include/registry.go`).
//!
//! Implemented subsets, each against the official source:
//! - api (`service/api`, `daemon/started_service.proto`):
//!   gRPC-Web (HTTP/1.1) + native gRPC over h2 (h2c preface
//!   mux) + dashboard static files + CORS + Bearer secret;
//!   unary and server-streaming Subscribe* methods plus the
//!   grpc-websockets bridge (`service/api/web_bridge*.go`),
//!   endpoint-status subscribes (openconnect/openvpn/ikev2,
//!   from engine-recorded transitions), STUN and
//!   network-quality tests, ProvideUSBDevices bidi (h2 and
//!   websocket; gRPC-Web carries a single message).
//!   Tailscale SSH session and taildrop send bidi streams
//!   run through the Rust Tailscale node (api_tailscale.rs);
//!   Tailscale status, ping and management use the same endpoint
//!   (api_tailscale_management.rs). Taildrop inbox is not connected.
//!   Deviations: SubscribeServiceStatus only reports
//!   STARTED, network-quality is a simplified single-flow
//!   measurement reporting Low accuracy.
//! - resolved (`service/resolved`): DNS listener (UDP+TCP)
//!   forwarding into the DNS router, plus the D-Bus
//!   `org.freedesktop.resolve1` Manager registration on the
//!   Linux system bus (minimal wire implementation; Android
//!   has no system bus and runs DNS-only, logged).
//! - ssm-api (`service/ssmapi`): user CRUD + traffic stats over
//!   HTTP, wired to managed shadowsocks inbounds, cache file
//!   in the official format. HTTP services (ssm/realm/derp/
//!   ccm/ocm) answer both HTTP/1.1 and h2 (h2c preface / TLS
//!   ALPN) through a bridge to the HTTP/1.1 handlers.
//! - derp (`service/derp`, tailscale `derp`/`derpserver`):
//!   frame relay (ServerKey/ClientInfo/ServerInfo/SendPacket/
//!   RecvPacket/PeerGone/PeerPresent/Ping/Pong/KeepAlive/
//!   NotePreferred/WatchConns/ClosePeer/ForwardPacket with
//!   mesh key), probe/bootstrap-dns/home/robots/generate_204,
//!   STUN binding responder, mesh dial-out (`mesh_with`:
//!   WatchConns + packet forwarders, reconnect loop).
//!   verify_client_endpoint admits self + netmap peer node
//!   keys from the Rust Tailscale node (official Admission
//!   Sources); verify_client_inbound validates with the
//!   official errors and a real tailcat peer still fails
//!   startup explicitly (tailcat runtime not ported).
//!   verify_client_key and verify_client_url (admission
//!   POST) are enforced; admission is any-of across
//!   keys/sources/URLs (sing-tailscale derp/admission.go).
//! - hysteria-realm (`protocol/hysteria2/realm_server.go`):
//!   full HTTP API incl. SSE events and punch connect flow,
//!   over HTTP/1.1 and h2.
//! - oom-killer (`service/oomkiller`): adaptive timer with
//!   official thresholds/growth-rate trigger/reset
//!   suppression, memory_limit / available / iOS
//!   network-extension (host flag) policies, host-driven
//!   Recorder (oom_draft timeline/events, promote/report).
//! - usbip-server/client (`service/usbip`, sing-usbip
//!   `protocol.go`): OP_REQ_DEVLIST/OP_REQ_IMPORT wire
//!   protocol; default provider enumerates
//!   /sys/bus/usb/devices on Linux (real-device URB
//!   forwarding not ported, import returns DeviceError);
//!   dynamic provider devices arrive via ProvideUSBDevices
//!   and import forwards URBs to the provider; the client
//!   VHCI-attaches matched devices on Linux direct
//!   connections.
//! - ccm/ocm (SBR `service/ccm`, `service/ocm`): credential
//!   loading at Start (incl. OAuth refresh with persistence),
//!   user Bearer auth, reverse proxy with Authorization
//!   injection, usage accounting (`usages_path`,
//!   `service/ccm/service_usage.go` +
//!   `service/ocm/service_usage.go` pricing/combination/cost
//!   file format) and the ocm websocket relay
//!   (`service/ocm/service_websocket.go`).
//!
//! Service listen detour is accepted and ignored, matching
//! upstream (services serve their listener directly).
//! No build-tag gating: every service type registers on
//! every platform (superset of upstream `with_*` tags);
//! platform-restricted services fail at start where upstream
//! would not compile them in.

use crate::ServiceManager;
use common::{msg, BoxStream, CoreError, LogLevel};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Split into submodules below (move-only refactor); the
// glob re-exports keep every `crate::...` path unchanged.
mod api_dispatch;
mod api_h2;
mod api_http;
mod api_messages;
mod api_nq;
mod api_proto;
mod api_stream;
mod api_stun;
mod api_tailscale;
mod api_tailscale_management;
use api_tailscale_management::*;
mod api_ws;
mod ccm_ocm;
mod ccm_ocm_relay;
mod ccm_ocm_server;
mod dashboard;
mod derp;
mod derp_mesh;
mod dispatch;
mod http_h2;
mod http_server;
mod oom;
mod realm;
mod resolve1;
mod resolved;
mod resolved_server;
mod ssm;
mod usage_pricing;
mod usage_tracker;
mod usbip;
mod usbip_client;
mod usbip_server;
mod util;

#[allow(unused_imports)]
pub use api_dispatch::*;
#[allow(unused_imports)]
pub use api_h2::*;
#[allow(unused_imports)]
pub use api_http::*;
#[allow(unused_imports)]
pub use api_messages::*;
#[allow(unused_imports)]
pub use api_nq::*;
#[allow(unused_imports)]
pub use api_proto::*;
#[allow(unused_imports)]
pub use api_stream::*;
#[allow(unused_imports)]
pub use api_stun::*;
#[allow(unused_imports)]
pub use api_tailscale::*;
#[allow(unused_imports)]
pub use api_ws::*;
#[allow(unused_imports)]
pub use ccm_ocm::*;
#[allow(unused_imports)]
pub use ccm_ocm_relay::*;
#[allow(unused_imports)]
pub use ccm_ocm_server::*;
#[allow(unused_imports)]
pub use dashboard::*;
#[allow(unused_imports)]
pub use derp::*;
#[allow(unused_imports)]
pub use derp_mesh::*;
#[allow(unused_imports)]
pub use dispatch::*;
#[allow(unused_imports)]
pub use http_h2::*;
#[allow(unused_imports)]
pub use http_server::*;
#[allow(unused_imports)]
pub use oom::*;
#[allow(unused_imports)]
pub use platform::dbus::*;
#[allow(unused_imports)]
pub use realm::*;
#[allow(unused_imports)]
pub use resolve1::*;
#[allow(unused_imports)]
pub use resolved::*;
#[allow(unused_imports)]
pub use resolved_server::*;
#[allow(unused_imports)]
pub use ssm::*;
#[allow(unused_imports)]
pub use usage_pricing::*;
#[allow(unused_imports)]
pub use usage_tracker::*;
#[allow(unused_imports)]
pub use usbip::*;
#[allow(unused_imports)]
pub use usbip_client::*;
#[allow(unused_imports)]
pub use usbip_server::*;
#[allow(unused_imports)]
pub use util::*;

#[cfg(test)]
mod tests;
