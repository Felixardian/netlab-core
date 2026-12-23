#![allow(deprecated)]
//! QUIC infrastructure (official: `common/quic/`,
//! `transport/v2rayquic/`, sing-quic): quinn AsyncUdpSocket
//! adapters (UDP / detour PacketConn / Salamander / XPlus /
//! port hopping), congestion controllers (Brutal, BBR
//! profiles), QPACK (HTTP/3 header compression), and
//! server-side ECH over QUIC. Proxy protocols (hysteria2,
//! tuic, naive) stay in proto; this crate only provides the
//! QUIC substrate they build on.

pub mod bbr_profile;
pub mod brutal;
pub mod ech_quic;
pub mod qpack;
pub mod quic;

/// Default receive windows for sing-quic-governed endpoints
/// when the user configures none (perf B3, honk B QUIC
/// adaptive-window candidate). Official sagernet/quic-go
/// flow-control auto-tuning starts at a 2 MiB stream window
/// and grows it, while the application drains fast enough,
/// up to a 6 MiB stream / 15 MiB connection ceiling
/// (`DefaultInitialMaxStreamData` /
/// `DefaultMaxReceiveStreamFlowControlWindow` /
/// `DefaultMaxReceiveConnectionFlowControlWindow`).
/// quinn has no auto-tuning: its static default stream
/// window is 1,250,000 bytes (below even the official
/// initial window, capping one stream at window/RTT, e.g.
/// ~100 Mbps at 100 ms RTT) and its connection window is
/// unbounded. Static-at-ceiling is the closest equivalent:
/// the same BDP headroom official auto-tuning converges
/// to, with total receive buffering bounded by the
/// connection window. Deviation: the full window is
/// advertised from the first flight instead of growing
/// into it, so a peer may fill up to the connection cap
/// before the application reads; user-configured
/// `stream_receive_window` / `connection_receive_window`
/// still override, and hysteria2 keeps its own official
/// 8 MiB / 20 MiB client defaults.
pub const DEFAULT_STREAM_RECEIVE_WINDOW: u64 = 6 * 1024 * 1024;
pub const DEFAULT_CONNECTION_RECEIVE_WINDOW: u64 = 15 * 1024 * 1024;
