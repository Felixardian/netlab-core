#![allow(deprecated)]
//! Transport/security layer (official: `common/tls/`,
//! `transport/`): TLS client (rustls + hand-written uTLS/REALITY
//! TLS 1.3), v2ray transports (ws/http/quic/grpc/httpupgrade and
//! SBR xhttp), multiplex sessions (sing-mux), QUIC datagram
//! helpers, userspace IP stack device.

pub mod bbr_profile;
pub mod brutal;
pub mod ech_quic;
pub mod mux;
pub mod qpack;
pub mod quic;
pub mod realm;
pub mod sip003;
pub mod stack;
pub mod stream;
pub mod tcp_engine;
pub mod xhttp;
