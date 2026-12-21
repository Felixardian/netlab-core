//! Certificate provider registry consulted by the inbound TLS
//! server (`common/tls/std_server.go` GetCertificate +
//! `adapter/certificate/manager.go` Resolve).
//!
//! The provider runtimes live in the engine crate (they need
//! the HTTP client manager); the inbound TLS accept path lives
//! here and in proto, below the engine. Like the certificate
//! store (installed into the engine's `common::EngineScope`), the engine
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

fn registry() -> &'static Mutex<HashMap<String, Arc<dyn CertProvider>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, Arc<dyn CertProvider>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Install (or replace) the provider for `key`. Replacing is
/// how a restarted engine supersedes the previous instance's
/// providers, mirroring the certificate store slot.
pub fn register(key: &str, provider: Arc<dyn CertProvider>) {
    registry().lock().unwrap().insert(key.to_string(), provider);
}

pub fn lookup(key: &str) -> Option<Arc<dyn CertProvider>> {
    registry().lock().unwrap().get(key).cloned()
}

/// Synthetic registry key for an inline provider definition.
/// Identity is the options content that determines issuance
/// (type, domains, directory, provider URL, key type, request
/// type/validity, email, challenge toggles); two identical
/// inline definitions share one runtime, which matches
/// certmagic storage sharing upstream. Secret values are
/// deliberately not part of the key.
pub fn inline_key(provider: &option::CertificateProvider) -> String {
    format!(
        "\u{1}inline:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        provider.provider_type,
        provider.endpoint,
        provider.domain.join(","),
        provider.data_directory,
        provider.acme_provider,
        provider.key_type,
        provider.request_type,
        provider.requested_validity,
        provider.email,
        provider.disable_http_challenge,
        provider.disable_tls_alpn_challenge,
        provider.alternative_http_port,
        provider.alternative_tls_port,
        provider
            .dns01
            .as_ref()
            .map(|dns| dns.provider.as_str())
            .unwrap_or_default(),
    )
}

/// Registry key a `tls` block resolves through, if it uses a
/// certificate provider at all.
pub fn tls_provider_key(tls: &option::InboundTlsOptions) -> Option<String> {
    if let Some(reference) = &tls.certificate_provider {
        return Some(match reference {
            option::CertificateProviderRef::Tag(tag) => tag.clone(),
            option::CertificateProviderRef::Inline(provider) => inline_key(provider),
        });
    }
    tls.acme.as_ref().map(|provider| inline_key(provider))
}
