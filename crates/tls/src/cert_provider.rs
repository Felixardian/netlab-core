//! Certificate provider registry consulted by the inbound TLS
//! server (`common/tls/std_server.go` GetCertificate +
//! `adapter/certificate/manager.go` Resolve).
//!
//! The provider runtimes live in the engine crate (they need
//! the HTTP client manager); the inbound TLS accept path lives
//! here and in proto, below the engine. Like the certificate
//! store (installed into the engine's `runtime::EngineScope`), the engine
//! installs started providers into this process-global
//! registry at startup: top-level providers by tag, inline
//! `tls.certificate_provider` / legacy `tls.acme` providers by
//! a synthetic key derived from their options identity (see
//! `inline_key`). A lookup miss is an explicit handshake-time
//! error, never a silent fallback to a static certificate.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// One started certificate provider
/// (`adapter.CertificateProvider` +
/// `adapter.ACMECertificateProvider`).
pub trait CertProvider: Send + Sync {
    /// `GetCertificate(hello)`: certificate for this SNI /
    /// ALPN offer, or None when unavailable (handshake fails,
    /// as a Go GetCertificate error does).
    fn resolve(
        &self,
        server_name: Option<&str>,
        alpn: &[Vec<u8>],
    ) -> Option<Arc<rustls::sign::CertifiedKey>>;
    /// `GetACMENextProtos`: `["acme-tls/1"]` when the
    /// TLS-ALPN-01 challenge is served on the inbound itself,
    /// else empty.
    fn acme_next_protos(&self) -> Vec<String> {
        Vec::new()
    }
}

type Registry = Mutex<HashMap<(u64, String), Arc<dyn CertProvider>>>;

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Install (or replace) the provider for `key` under the
/// current engine scope (0 = no scope). Keyed by
/// (engine_id, key): two engines in one process with the
/// same provider tag must not supersede each other.
pub fn register(key: &str, provider: Arc<dyn CertProvider>) {
    let scope_id = runtime::current_engine_scope().map_or(0, |scope| scope.id());
    register_for_scope(scope_id, key, provider);
}

pub fn register_for_scope(scope_id: u64, key: &str, provider: Arc<dyn CertProvider>) {
    registry()
        .lock()
        .unwrap()
        .insert((scope_id, key.to_string()), provider);
}

/// Remove every provider registered by one engine (Engine
/// drop): a destroyed engine's providers must not serve a
/// later engine that reuses the tag.
pub fn unregister_for_scope(scope_id: u64, key: &str) {
    registry()
        .lock()
        .unwrap()
        .remove(&(scope_id, key.to_string()));
}

pub fn lookup_for_scope(scope_id: u64, key: &str) -> Option<Arc<dyn CertProvider>> {
    registry()
        .lock()
        .unwrap()
        .get(&(scope_id, key.to_string()))
        .cloned()
}

pub fn unregister_scope(scope_id: u64) {
    registry()
        .lock()
        .unwrap()
        .retain(|(id, _), _| *id != scope_id);
}

pub fn lookup(key: &str) -> Option<Arc<dyn CertProvider>> {
    let registry = registry().lock().unwrap();
    if let Some(scope) = runtime::current_engine_scope() {
        if let Some(provider) = registry.get(&(scope.id(), key.to_string())) {
            return Some(provider.clone());
        }
    }
    if let Some(provider) = registry.get(&(0, key.to_string())) {
        return Some(provider.clone());
    }
    // No scope on this task (foreign thread): only resolve
    // when unambiguous across engines.
    let mut matches = registry
        .iter()
        .filter(|((_, k), _)| k == key)
        .map(|(_, provider)| provider.clone());
    match (matches.next(), matches.next()) {
        (Some(provider), None) => Some(provider),
        _ => None,
    }
}

/// Registry key a `tls` block resolves through, if it uses a
/// certificate provider at all. The engine resolves
/// certificate_provider/acme definitions to keys and injects
/// them into the common TLS fields at construct time
/// (Phase 2b); tls only reads the injected key.
pub fn tls_provider_key(tls: &common::InboundTlsOptions) -> Option<String> {
    tls.certificate_provider_key
        .clone()
        .or_else(|| tls.acme_provider_key.clone())
}
