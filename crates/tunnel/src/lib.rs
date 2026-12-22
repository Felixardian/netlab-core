//! Tunnel domain: TUN JudgeFlow pre-match, flow
//! dispatch/NAT, UDP NAT/session table, bridge packet
//! backends, ICMP ping port, endpoint lifecycle, and
//! connection/traffic statistics.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `protocol/tun/inbound.go` JudgeFlow, `route/route.go`
//!   PreMatch/preMatchFlow, `adapter/router.go`
//!   PreMatchResult (see `flow.rs`); sing-tun
//!   `flow.go`/`flow_dispatch.go`/`flow_nat.go`/
//!   `flow_reject.go`/`flow_dns.go` dispatch semantics
//!   (see `tun_dispatch.rs`), `stack.go` stack kinds and
//!   `stack_system.go` kernel-listener NAT (see `tun.rs`,
//!   `tun_system.rs`).
//! - `route/route.go` routeConnection /
//!   routePacketConnection, `common/trafficcontrol`
//!   tracking, `common/interrupt` group interruption
//!   (see `data_plane.rs`, `connection.rs`); UDP session
//!   NAT mapping/filtering (see `udp.rs`).
//! - `protocol/bridge/` outbound backends (see
//!   `bridge.rs`), `protocol/direct/outbound.go`
//!   PreMatchFlow + sing-tun `ping/destination.go` (see
//!   `ping.rs`), endpoint registry Start/Close stages
//!   (see `endpoint.rs`).
//!
//! Phase 3f assembly (docs/architecture-phase3-audit.md
//! §4/§5.2/§6): the tunnel state (former Engine
//! TunnelState, 9 fields) plus
//! udp/flow/bridge/ping/endpoint and the proto TUN
//! judge/dispatch/NAT core moved whole into this crate
//! as [`TunnelManager`]; the engine is the composition
//! root. It injects the configuration snapshot at
//! construction, then itself weakly as the host
//! contract — `adapter::TunnelContext` (route planning,
//! FakeIP reverse mapping, sniffing, flow-tracker
//! creation, group interrupt registration,
//! routed/accepted leaf dials, endpoint
//! registry/status/broker records, auto-redirect
//! listeners, log/scope narrow contract) plus
//! [`TunnelHost`] (configuration-typed kind/dynamic
//! clones and the concrete endpoint factory). The
//! data-plane entry points the engine exposes through
//! `adapter::DialContext` (judge_flow / dial_accepted /
//! udp_forward* / icmp_echo) converge on
//! `adapter::TunnelDataPlane`, implemented here; the
//! engine's DialContext delegates inside its per-box
//! scope. GROUP_CHAIN recording/interrupt registration
//! and the EXCHANGE_DIAL_DEPTH guard keep their
//! adapter semantics unchanged. Proto keeps only the
//! TUN inbound thin shell (start_tun* lifecycle entry
//! points, TunHandle wrapper, host fd channel) and
//! depends on this crate for the stack core; this crate
//! never depends on engine/proto/endpoint/dns/group/
//! route concrete implementations. The manager holds
//! the host weakly — the engine owns the manager, never
//! the reverse — while detached work that formerly
//! captured Arc<Engine> holds the host strong for its
//! lifetime, preserving the old keep-alive semantics.
//! Tunnel connection lifecycle, UDP forwarding, NAT/
//! session handling, statistics, interrupt and
//! close/cancel error semantics are unchanged from the
//! former `impl Engine` / proto code.

pub mod bridge;
pub mod connection;
pub mod data_plane;
pub mod endpoint;
pub mod flow;
pub mod host;
pub mod manager;
pub mod ping;
pub mod tun;
pub mod tun_dispatch;
pub mod tun_system;
pub mod udp;

pub use connection::ConnectionInfo;
pub use host::{BuiltEndpoint, TunnelHost};
pub use manager::TunnelManager;
