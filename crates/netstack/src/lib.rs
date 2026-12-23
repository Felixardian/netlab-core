//! Userspace IP network stack (official: sing-tun Go stack,
//! `transport/device`): IP header parsing and the pure
//! user-space TCP state machine (IP packets in, IP packets +
//! events out). No sockets, no platform calls, no routing
//! decisions — TUN/endpoint dispatchers own those.

pub mod egress;
pub mod stack;
pub mod tcp_engine;
