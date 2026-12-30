#![allow(deprecated)]
//! TLS layer (official: `common/tls/`): rustls + hand-written
//! uTLS/REALITY TLS 1.3, ECH, certificate store/provider
//! registry, capability dispatch (ResolvedTlsConfig).
//! Phase 2b: extracted from transport; depends only on
//! common/runtime, never option.

#[cfg(feature = "boring-utls")]
pub mod boring_utls;
pub mod cert_provider;
pub mod cert_store;
pub mod client;
pub mod ech_query;
pub mod ech_server;
pub mod fragment;
pub mod hpke;
pub mod ktls;
pub mod record_io;
pub mod server;
pub mod tls;
pub mod tls13;
pub mod tls_dispatch;
pub mod tls_spoof;
mod utls_fork;
pub mod utls_matrix;
#[cfg(test)]
mod utls_structure;
pub mod verify;
