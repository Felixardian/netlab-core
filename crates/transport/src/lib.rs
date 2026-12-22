#![allow(deprecated)]
//! Application transport layer (official: `transport/`):
//! v2ray transports (ws/http/quic/grpc/httpupgrade and SBR
//! xhttp), multiplex sessions (sing-mux), SIP003 plugins,
//! realm NAT traversal. TLS lives in the tls crate, QUIC
//! substrate in the quic crate, userspace IP stack in the
//! netstack crate.

pub mod mux;
pub mod realm;
pub mod sip003;
pub mod stream;
pub mod xhttp;
