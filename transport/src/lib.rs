#![allow(deprecated)]
//! Transport/security layer (official: `common/tls/`,
//! `transport/`): TLS client (rustls + hand-written uTLS/REALITY
//! TLS 1.3), v2ray transports (ws/http/quic/grpc/httpupgrade and
//! SBR xhttp), multiplex sessions (sing-mux), QUIC datagram
//! helpers, userspace IP stack device.

pub mod bbr_profile;
#[cfg(feature = "boring-utls")]
pub mod boring_utls;
pub mod brutal;
pub mod cert_provider;
pub mod cert_store;
pub mod ech_quic;
pub mod ech_server;
pub mod hpke;
pub mod ktls;
#[cfg(feature = "legacy-tls")]
pub mod legacy_tls;
pub mod mux;
pub mod packet_io;
pub mod qpack;
pub mod quic;
pub mod realm;
pub mod record_io;
pub mod sip003;
pub mod stack;
pub mod stream;
pub mod tcp_engine;
pub mod tls;
pub mod tls13;
pub mod tls_dispatch;
pub mod xhttp;
