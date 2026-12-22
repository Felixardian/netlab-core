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
