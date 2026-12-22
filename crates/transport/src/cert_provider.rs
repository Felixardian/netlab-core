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

/// Synthetic registry key for an inline provider definition:
/// SHA-256 over the complete normalized non-secret
/// configuration. Secrets are deliberately excluded
/// (explicit design: credential rotation reuses the
/// runtime/storage identity); every non-secret field —
/// including dns01 override_domain and http_client —
/// participates, so changing one cannot collide with a
/// differently-configured runtime.
pub fn inline_key(provider: &option::CertificateProvider) -> String {
    use sha2::Digest as _;
    let mut canonical = String::new();
    let mut field = |name: &str, value: &str| {
        canonical.push_str(name);
        canonical.push('=');
        canonical.push_str(&value.len().to_string());
        canonical.push(':');
        canonical.push_str(value);
        canonical.push('\n');
    };
    field("provider_type", &provider.provider_type);
    field("domain", &provider.domain.join(","));
    field("data_directory", &provider.data_directory);
    field("default_server_name", &provider.default_server_name);
    field("email", &provider.email);
    field("acme_provider", &provider.acme_provider);
    field(
        "disable_http_challenge",
        &provider.disable_http_challenge.to_string(),
    );
    field(
        "disable_tls_alpn_challenge",
        &provider.disable_tls_alpn_challenge.to_string(),
    );
    field(
        "alternative_http_port",
        &provider.alternative_http_port.to_string(),
    );
    field(
        "alternative_tls_port",
        &provider.alternative_tls_port.to_string(),
    );
    field("external_account_key_id", &provider.external_account_key_id);
    field("key_type", &provider.key_type);
    field("profile", &provider.profile);
    field("request_type", &provider.request_type);
    field(
        "requested_validity",
        &provider.requested_validity.to_string(),
    );
    field("endpoint", &provider.endpoint);
    match &provider.dns01 {
        None => field("dns01", ""),
        Some(dns) => {
            field("dns01.provider", &dns.provider);
            field("dns01.ttl", dns.ttl.as_deref().unwrap_or_default());
            field(
                "dns01.propagation_delay",
                dns.propagation_delay.as_deref().unwrap_or_default(),
            );
            field(
                "dns01.propagation_timeout",
                dns.propagation_timeout.as_deref().unwrap_or_default(),
            );
            field("dns01.resolvers", &dns.resolvers.join(","));
            field("dns01.override_domain", &dns.override_domain);
            field("dns01.access_key_id", &dns.access_key_id);
            field("dns01.region_id", &dns.region_id);
            field("dns01.username", &dns.username);
            field("dns01.subdomain", &dns.subdomain);
            field("dns01.server_url", &dns.server_url);
        }
    }
    match &provider.http_client {
        None => field("http_client", ""),
        Some(option::HttpClientRef::Tag(tag)) => field("http_client.tag", tag),
        Some(option::HttpClientRef::Inline(client)) => {
            field("http_client.inline", &format!("{client:?}"))
        }
    }
    let digest = sha2::Sha256::digest(canonical.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("\u{1}inline:{hex}")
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

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> option::CertificateProvider {
        let options = option::parse(
            r#"{"inbounds":[{"type":"trojan","tag":"in","listen_port":443,
                "tls":{"enabled":true,"certificate_provider":{
                    "type":"acme","domain":["example.com"],
                    "dns01_challenge":{"provider":"cloudflare",
                        "api_token":"token-a"}}}}]}"#,
        )
        .unwrap();
        match &options.all_inbound_tls()[0].certificate_provider {
            Some(option::CertificateProviderRef::Inline(provider)) => (**provider).clone(),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn inline_key_changes_with_credential_override_and_http_client() {
        let base = provider();
        let base_key = inline_key(&base);
        assert_eq!(base_key, inline_key(&base.clone()));
        assert!(!base_key.contains("token-a"), "secret leaked into key");
        let mut changed = base.clone();
        changed.dns01.as_mut().unwrap().api_token.0 = "token-b".to_string();
        assert_eq!(base_key, inline_key(&changed), "secret excluded by design");
        let mut changed = base.clone();
        changed.dns01.as_mut().unwrap().override_domain =
            "_acme-challenge.other.example".to_string();
        assert_ne!(base_key, inline_key(&changed), "override_domain");
        let mut changed = base.clone();
        changed.http_client = Some(option::HttpClientRef::Tag("download".to_string()));
        assert_ne!(base_key, inline_key(&changed), "http_client tag");
        let mut changed = base;
        changed.http_client = Some(option::HttpClientRef::Inline(Box::default()));
        assert_ne!(base_key, inline_key(&changed), "http_client inline");
    }
}
