#![allow(deprecated)]
//! Transport/security layer (official: `common/tls/`,
//! `transport/`): TLS client, v2ray websocket stream, QUIC
//! datagram helpers, userspace IP stack device.

pub mod quic;
pub mod reality;
pub mod stack;
pub mod stream;
pub mod tls;
