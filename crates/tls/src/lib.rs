#![allow(deprecated)]
//! TLS layer (official: `common/tls/`): rustls + hand-written
//! uTLS/REALITY TLS 1.3, ECH, certificate store/provider
//! registry, capability dispatch (ResolvedTlsConfig).
//! Phase 2b: extracted from transport; depends only on
//! common/runtime, never option.

#[cfg(all(feature = "legacy-tls", feature = "boring-utls"))]
compile_error!(
    "features `legacy-tls` and `boring-utls` are mutually exclusive: \
     vendored OpenSSL and BoringSSL export the same SSL_*/EVP_* symbols \
     and cannot link into one binary; enable at most one"
);

#[cfg(feature = "boring-utls")]
pub mod boring_utls;
pub mod cert_provider;
pub mod cert_store;
pub mod ech_server;
pub mod hpke;
pub mod ktls;
#[cfg(feature = "legacy-tls")]
pub mod legacy_tls;
pub mod record_io;
pub mod tls;
pub mod tls13;
pub mod tls_dispatch;
pub mod tls_spoof;
