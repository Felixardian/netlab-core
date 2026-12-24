//! Certificate provider runtimes: ACME and Cloudflare Origin
//! CA (`certificate_providers[]`, inline `tls.certificate_provider`,
//! legacy `tls.acme`).
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `adapter/certificate_provider.go` (provider interface,
//!   ACME next-protos), `adapter/certificate/manager.go`
//!   (shared tag resolve, inline create, duplicate tag),
//!   `box.go` (providers created before endpoints/inbounds).
//! - `service/acme/service.go`: directory selection
//!   (letsencrypt/zerossl/custom https), ZeroSSL email/EAB
//!   rules, key types, IP-domain shortlived profile, DNS-01
//!   solvers (alidns/cloudflare/acmedns), data directory,
//!   ManageAsync obtain + renewal, GetCertificate,
//!   acme-tls/1 next-proto when TLS-ALPN-01 is served inline.
//! - `common/tls/acme.go`: legacy inline ACME (ManageSync).
//! - `common/tls/std_server.go`: certificate_provider/acme
//!   mutual exclusion, insecure unused with provider, pure
//!   acme-tls/1 offer gets the challenge certificate.
//! - `service/origin_ca/service.go`: hostname normalization,
//!   token/key exclusivity, CSR + Cloudflare API request,
//!   cached-certificate load, renew-before min(1/3 lifetime,
//!   30d), retry backoff 1m..1h, storage layout.
//! - `option/acme.go`, `option/origin_ca.go`,
//!   `option/tls_acme.go`, `option/certificate_provider.go`.
//!
//! The ACME protocol client itself is written here against
//! RFC 8555 (directory, nonce, JWS account/order/authz,
//! http-01 / tls-alpn-01 / dns-01, finalize, download,
//! renewalInfo/ARI) instead of certmagic; observable config
//! semantics follow the files above. Deviations (explicit):
//! - Storage layout is this implementation's own files under
//!   data_directory (or the platform default below), not
//!   certmagic's; certificates obtained by Go sing-box are
//!   not read. Account/cert keys persist across restarts.
//! - Default storage when data_directory is empty:
//!   `$XDG_DATA_HOME/sing-box/certmagic` or
//!   `~/.local/share/sing-box/certmagic` (certmagic's
//!   platform default equivalent); on Android the host
//!   working directory `certmagic`.
//! - DNS-01 propagation check polls the configured resolvers
//!   (or system resolver) for the TXT record; certmagic's
//!   authoritative-server walk is not reproduced.
//! - tls-alpn-01 on an alternative port and http-01 are
//!   served by dedicated listeners; on the inbound port the
//!   challenge certificate is selected by pure acme-tls/1
//!   ALPN offer (std_server.go), as upstream.
//! - tailscale providers fetch pairs from the endpoint's
//!   tsnet node ahead of handshakes (official GetCertificate
//!   fetches per SNI; the synchronous resolve hook here
//!   cannot wait, so a handshake before the first fetch
//!   fails explicitly and new cert domains land on refresh).

use crate::ServiceManager;
use common::{msg, CoreError};
use common::{CertificateProvider, CertificateProviderRef};
use http_client::HttpTransport;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod der;
use der::*;
pub use der::{b64_decode, b64url};
mod key;
use key::*;
pub use key::{KeyKind, LeafInfo, SigningKey};
mod storage;
pub use storage::ProviderStorage;
use storage::*;
mod challenge;
pub use challenge::tls_alpn_challenge_cert;
use challenge::*;
mod acme;
use acme::*;
pub use acme::{hmac_sha256, origin_ca_obtain_at, AcmeClient};

// ----------------------------------------------------------------
// Provider state + GetCertificate
// ----------------------------------------------------------------

#[doc(hidden)]
pub struct ProviderState {
    #[doc(hidden)]
    pub options: CertificateProvider,
    #[doc(hidden)]
    pub storage: ProviderStorage,
    #[doc(hidden)]
    pub transport: HttpTransport,
    #[doc(hidden)]
    pub current: RwLock<Option<Arc<rustls::sign::CertifiedKey>>>,
    #[doc(hidden)]
    pub leaf: RwLock<Option<LeafInfo>>,
    /// tls-alpn-01 challenge certificates by domain.
    #[doc(hidden)]
    pub challenge_certs: RwLock<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
    /// http-01 token -> key authorization.
    #[doc(hidden)]
    pub http_tokens: Arc<Mutex<HashMap<String, String>>>,
    #[doc(hidden)]
    pub listeners_started: Mutex<bool>,
    /// Shared HTTP-01/TLS-ALPN-01 connection admission.
    #[doc(hidden)]
    pub challenge_admission: Arc<tokio::sync::Semaphore>,
    /// Serializes issuance (initial obtain vs renewal vs
    /// ARI-triggered): one order at a time per provider.
    #[doc(hidden)]
    pub obtain_lock: tokio::sync::Mutex<()>,
    /// ARI suggested renewal time (unix), when known.
    #[doc(hidden)]
    pub ari_renew_at: Mutex<Option<i64>>,
}

fn certified_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<rustls::sign::CertifiedKey>, CoreError> {
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        pem_blocks(cert_pem, "CERTIFICATE")
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
    if chain.is_empty() {
        return Err(msg("certificate provider: certificate chain is empty"));
    }
    let key_der = pem_blocks(key_pem, "")
        .into_iter()
        .next()
        .ok_or_else(|| msg("certificate provider: missing private key"))?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
        .map_err(|e| msg(format!("certificate provider: parse key: {e}")))?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| msg(format!("certificate provider: key pair: {e}")))?;
    // CertifiedKey::new does not verify the pair: a cert A +
    // key B mismatch must fail here, not at handshake time.
    let leaf_spki = x509_parser::parse_x509_certificate(&chain[0])
        .map(|(_, cert)| cert.public_key().raw.to_vec())
        .map_err(|e| msg(format!("certificate provider: parse leaf: {e}")))?;
    if !matches!(signing_key.public_key(), Some(spki) if spki.as_ref() == leaf_spki.as_slice()) {
        return Err(msg(
            "certificate provider: private key does not match certificate",
        ));
    }
    Ok(Arc::new(rustls::sign::CertifiedKey::new(
        chain,
        signing_key,
    )))
}

fn name_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        name.strip_suffix(suffix)
            .is_some_and(|head| head.ends_with('.') && !head[..head.len() - 1].contains('.'))
    } else {
        pattern == name
    }
}

impl ProviderState {
    #[doc(hidden)]
    pub fn set_current(&self, cert_pem: &str, key_pem: &str) -> Result<LeafInfo, CoreError> {
        let certified = certified_key(cert_pem, key_pem)?;
        let leaf_der = pem_blocks(cert_pem, "CERTIFICATE")
            .into_iter()
            .next()
            .ok_or_else(|| msg("certificate provider: certificate chain is empty"))?;
        let leaf = parse_leaf(&leaf_der)
            .ok_or_else(|| msg("certificate provider: parse leaf certificate"))?;
        *self.current.write().unwrap() = Some(certified);
        let summary = LeafInfo {
            not_before: leaf.not_before,
            not_after: leaf.not_after,
            dns_names: leaf.dns_names.clone(),
            ip_names: leaf.ip_names.clone(),
            common_name: leaf.common_name.clone(),
            public_key_oid: leaf.public_key_oid.clone(),
            serial_der: leaf.serial_der.clone(),
        };
        *self.leaf.write().unwrap() = Some(leaf);
        Ok(summary)
    }

    fn matches_domains(&self, leaf: &LeafInfo) -> bool {
        // origin_ca matchesCertificate: leaf SAN set equals the
        // requested set (normalized) and key algorithm matches
        // request_type. ACME: every requested domain covered.
        if self.options.provider_type == "cloudflare-origin-ca" {
            let mut leaf_names: Vec<String> =
                if leaf.dns_names.is_empty() && !leaf.common_name.is_empty() {
                    vec![leaf.common_name.clone()]
                } else {
                    leaf.dns_names.clone()
                };
            for name in &mut leaf_names {
                *name = name.trim().trim_end_matches('.').to_ascii_lowercase();
            }
            leaf_names.sort();
            leaf_names.dedup();
            if leaf_names != self.options.domain {
                return false;
            }
            // rsaEncryption 1.2.840.113549.1.1.1 / ecPublicKey
            // 1.2.840.10045.2.1 (x509-parser OID bytes).
            return match self.options.request_type.as_str() {
                "origin-ecc" => leaf.public_key_oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
                _ => leaf.public_key_oid == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            };
        }
        self.options.domain.iter().all(|domain| {
            if domain.parse::<std::net::IpAddr>().is_ok() {
                leaf.ip_names.iter().any(|ip| ip == domain)
            } else {
                leaf.dns_names.iter().any(|san| name_matches(san, domain))
            }
        })
    }

    /// Issuance acceptance (ACME + Origin CA shared):
    /// pair match, SAN one-directional coverage, validity
    /// window — all before anything is stored, so a bad
    /// response never overwrites the previous certificate.
    #[doc(hidden)]
    pub fn validate_issued(&self, cert_pem: &str, key_pem: &str) -> Result<LeafInfo, CoreError> {
        certified_key(cert_pem, key_pem)?;
        let leaf_der = pem_blocks(cert_pem, "CERTIFICATE")
            .into_iter()
            .next()
            .ok_or_else(|| msg("certificate provider: certificate chain is empty"))?;
        let leaf = parse_leaf(&leaf_der)
            .ok_or_else(|| msg("certificate provider: parse leaf certificate"))?;
        let now = unix_now();
        if now < leaf.not_before || now > leaf.not_after {
            return Err(msg(
                "certificate provider: issued certificate outside validity window",
            ));
        }
        if !self.matches_domains(&leaf) {
            return Err(msg(
                "certificate provider: issued certificate does not cover requested domains",
            ));
        }
        Ok(LeafInfo {
            not_before: leaf.not_before,
            not_after: leaf.not_after,
            dns_names: leaf.dns_names.clone(),
            ip_names: leaf.ip_names.clone(),
            common_name: leaf.common_name.clone(),
            public_key_oid: leaf.public_key_oid.clone(),
            serial_der: leaf.serial_der.clone(),
        })
    }

    /// Load cached certificate; returns true when a usable
    /// (unexpired, matching) certificate is now current.
    fn load_cached(&self) -> bool {
        let Some((cert_pem, key_pem)) = self.storage.load() else {
            return false;
        };
        match self.set_current(&cert_pem, &key_pem) {
            Ok(leaf) => {
                let now = unix_now();
                if now < leaf.not_before || now > leaf.not_after || !self.matches_domains(&leaf) {
                    *self.current.write().unwrap() = None;
                    *self.leaf.write().unwrap() = None;
                    return false;
                }
                true
            }
            Err(_) => false,
        }
    }

    fn needs_obtain(&self) -> bool {
        let leaf = self.leaf.read().unwrap();
        match leaf.as_ref() {
            None => true,
            Some(leaf) => {
                let now = unix_now();
                if should_renew(leaf, now) {
                    return true;
                }
                self.ari_renew_at
                    .lock()
                    .unwrap()
                    .is_some_and(|at| now >= at)
            }
        }
    }
}

impl tls::cert_provider::CertProvider for ProviderState {
    fn resolve(
        &self,
        server_name: Option<&str>,
        alpn: &[Vec<u8>],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // Pure acme-tls/1 offer: challenge certificate
        // (std_server.go clone-config branch).
        if alpn.len() == 1 && alpn[0] == b"acme-tls/1" {
            // Strict SNI match only: no single-cert fallback,
            // a challenge cert must never answer another name.
            let certs = self.challenge_certs.read().unwrap();
            return server_name.and_then(|name| certs.get(&name.to_ascii_lowercase()).cloned());
        }
        let current = self.current.read().unwrap().clone()?;
        if self.options.provider_type == "cloudflare-origin-ca" {
            // origin_ca GetCertificate ignores ClientHello.
            return Some(current);
        }
        // certmagic GetCertificate: SNI must be a managed name
        // (or fall back to default_server_name).
        match server_name {
            // No SNI: serve the managed certificate for the
            // configured name set (default_server_name
            // fallback in certmagic).
            None | Some("") => Some(current),
            Some(name) => {
                // default_server_name applies only without
                // SNI (above); a present-but-unmanaged SNI
                // must not silently receive this certificate.
                if self
                    .options
                    .domain
                    .iter()
                    .any(|domain| name_matches(domain, name))
                {
                    Some(current)
                } else {
                    None
                }
            }
        }
    }

    fn acme_next_protos(&self) -> Vec<String> {
        // service/acme: nextProtos set when TLS-ALPN-01 is
        // enabled and no DNS-01 solver is configured.
        if self.options.provider_type == "acme"
            && !self.options.disable_tls_alpn_challenge
            && self.options.dns01.is_none()
        {
            vec!["acme-tls/1".to_string()]
        } else {
            Vec::new()
        }
    }
}

// ----------------------------------------------------------------
// Startup orchestration (box.go + manager Start stages)
// ----------------------------------------------------------------

/// Validation problems that fail startup listing all of them
/// (manager.Resolve / std_server.go construction errors;
/// tailscale endpoint reference checks from
/// protocol/tailscale/certificate_provider.go Start). Called
/// from Engine::unimplemented_services.
pub fn provider_problems(options: &common::Options) -> Vec<String> {
    let mut problems = Vec::new();
    let tags: Vec<&str> = options
        .certificate_providers
        .iter()
        .map(|p| p.tag.as_str())
        .collect();
    // C4: constructor validation (official
    // NewCertificateProvider) runs here at engine
    // construction/start, not at config parse.
    fn construction(provider: &CertificateProvider, legacy_acme: bool) -> Option<String> {
        let mut provider = provider.clone();
        provider
            .validate_construction(legacy_acme)
            .err()
            .map(|error| error.to_string())
    }
    fn tailscale_endpoint_problem(
        options: &common::Options,
        provider: &CertificateProvider,
    ) -> Option<String> {
        if provider.provider_type != "tailscale" || provider.endpoint.is_empty() {
            return None;
        }
        match options
            .endpoints
            .iter()
            .find(|endpoint| endpoint.tag == provider.endpoint)
        {
            None => Some(format!("endpoint not found: {}", provider.endpoint)),
            Some(endpoint) if !matches!(endpoint.kind, common::EndpointKind::Tailscale(_)) => {
                Some(format!("endpoint is not Tailscale: {}", provider.endpoint))
            }
            Some(_) => None,
        }
    }
    for provider in &options.certificate_providers {
        problems.extend(construction(provider, false));
        problems.extend(tailscale_endpoint_problem(options, provider));
    }
    for tls in options.all_inbound_tls() {
        if tls.certificate_provider.is_some() && tls.acme.is_some() {
            problems.push("certificate_provider and acme are mutually exclusive".to_string());
        }
        if tls.insecure && (tls.certificate_provider.is_some() || tls.acme.is_some()) {
            problems.push("tls: insecure is unused with certificate_provider".to_string());
        }
        match &tls.certificate_provider {
            Some(CertificateProviderRef::Tag(tag)) => {
                if !tags.contains(&tag.as_str()) {
                    problems.push(format!("certificate provider not found: {tag}"));
                }
            }
            Some(CertificateProviderRef::Inline(provider)) => {
                problems.extend(construction(provider, false));
                problems.extend(tailscale_endpoint_problem(options, provider));
            }
            _ => {}
        }
        if let Some(provider) = &tls.acme {
            problems.extend(construction(provider, true));
        }
    }
    problems
}

async fn obtain_and_store(
    engine: &Arc<ServiceManager>,
    state: &Arc<ProviderState>,
) -> Result<(), CoreError> {
    // Serialize issuance per provider; re-check the cache
    // inside the lock (another task/process may have
    // renewed meanwhile: origin_ca issueAndStoreCertificate
    // re-checks under lock).
    let _obtain_guard = state.obtain_lock.lock().await;
    if state.load_cached() && !state.needs_obtain() {
        return Ok(());
    }
    let (cert_pem, key_pem) = match state.options.provider_type.as_str() {
        "cloudflare-origin-ca" => origin_ca_obtain(engine, state).await?,
        _ => {
            let client = AcmeClient::new(engine.clone(), state.clone()).await?;
            client.obtain().await?
        }
    };
    let meta = json!({
        "type": state.options.provider_type,
        "domain": state.options.domain,
        "request_type": state.options.request_type,
        "requested_validity": state.options.requested_validity,
        "provider": state.options.acme_provider,
        "profile": state.options.profile,
    });
    state.validate_issued(&cert_pem, &key_pem)?;
    state.storage.store(&cert_pem, &key_pem, &meta)?;
    let leaf = state.set_current(&cert_pem, &key_pem)?;
    engine.log_tagged(
        common::LogLevel::Info,
        &common::instance_log_tag(
            "certificate-provider",
            &state.options.provider_type,
            &state.options.tag,
        ),
        format!(
            "certificate-provider/{}[{}]: updated certificate for {}, expires at {}",
            state.options.provider_type,
            state.options.tag,
            state.options.domain.join(","),
            format_rfc3339_utc(leaf.not_after)
        ),
    );
    // ARI: record the suggested renewal window when offered.
    if state.options.provider_type == "acme" {
        if let Ok(client) = AcmeClient::new(engine.clone(), state.clone()).await {
            if let Some(at) = client.ari_renew_at(&leaf).await {
                *state.ari_renew_at.lock().unwrap() = Some(at);
            }
        }
    }
    Ok(())
}

/// Renewal loop (certmagic maintain / origin_ca refreshLoop):
/// sleep until the renewal window, retry failures with
/// 1m..1h backoff, re-check at least every 6h (ARI).
fn spawn_renewal(engine: std::sync::Weak<ServiceManager>, state: Arc<ProviderState>) {
    runtime::spawn_scoped(async move {
        let mut retry_delay: Option<Duration> = None;
        loop {
            let wait = match retry_delay {
                Some(delay) => delay,
                None => {
                    let leaf = state.leaf.read().unwrap();
                    match leaf.as_ref() {
                        None => Duration::from_secs(60),
                        Some(leaf) => {
                            let mut renew_at = leaf.not_after - renew_before(leaf);
                            if let Some(ari) = *state.ari_renew_at.lock().unwrap() {
                                renew_at = renew_at.min(ari);
                            }
                            let seconds = (renew_at - unix_now()).max(60);
                            Duration::from_secs(seconds as u64).min(Duration::from_secs(6 * 3600))
                        }
                    }
                }
            };
            tokio::time::sleep(wait).await;
            // Weak: the loop must not keep Engine alive past
            // its last external reference (idle_timeout is
            // not a lifetime bound).
            let Some(engine) = engine.upgrade() else {
                return;
            };
            if !state.needs_obtain() && retry_delay.is_none() {
                // ARI re-check on the periodic wake.
                if state.options.provider_type == "acme" {
                    let leaf = state.leaf.read().unwrap().as_ref().map(|leaf| LeafInfo {
                        not_before: leaf.not_before,
                        not_after: leaf.not_after,
                        dns_names: leaf.dns_names.clone(),
                        ip_names: leaf.ip_names.clone(),
                        common_name: leaf.common_name.clone(),
                        public_key_oid: leaf.public_key_oid.clone(),
                        serial_der: leaf.serial_der.clone(),
                    });
                    if let Some(leaf) = leaf {
                        if let Ok(client) = AcmeClient::new(engine.clone(), state.clone()).await {
                            if let Some(at) = client.ari_renew_at(&leaf).await {
                                *state.ari_renew_at.lock().unwrap() = Some(at);
                            }
                        }
                    }
                }
                continue;
            }
            match obtain_and_store(&engine, &state).await {
                Ok(()) => retry_delay = None,
                Err(error) => {
                    engine.log_tagged(
                        common::LogLevel::Error,
                        &common::instance_log_tag(
                            "certificate-provider",
                            &state.options.provider_type,
                            &state.options.tag,
                        ),
                        format!(
                            "certificate-provider/{}[{}]: renew certificate: {error}",
                            state.options.provider_type, state.options.tag
                        ),
                    );
                    let remaining = state
                        .leaf
                        .read()
                        .unwrap()
                        .as_ref()
                        .map(|leaf| leaf.not_after - unix_now());
                    retry_delay = Some(match remaining {
                        Some(remaining) if remaining > 3600 => Duration::from_secs(3600),
                        Some(remaining) if remaining > 60 => {
                            Duration::from_secs((remaining / 2).max(60) as u64)
                        }
                        _ => Duration::from_secs(60),
                    });
                }
            }
        }
    });
}

/// Tailscale certificate provider runtime
/// (protocol/tailscale/certificate_provider.go): certificates
/// come from the endpoint's tsnet node (LocalClient CertPair
/// for the node's cert domains). Official GetCertificate
/// fetches on demand per SNI with a one-minute budget; the
/// transport resolve hook here is synchronous, so pairs are
/// fetched ahead for every cert domain and refreshed
/// periodically (deviation: a domain that appears after
/// start is picked up on the next refresh, and a handshake
/// before the first fetch fails explicitly instead of
/// waiting).
struct TailscaleCertProvider {
    endpoint_tag: String,
    certs: RwLock<HashMap<String, Arc<rustls::sign::CertifiedKey>>>,
}

impl tls::cert_provider::CertProvider for TailscaleCertProvider {
    fn resolve(
        &self,
        server_name: Option<&str>,
        _alpn: &[Vec<u8>],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // Official: missing SNI is an error.
        let name = server_name.filter(|name| !name.is_empty())?;
        let certs = self.certs.read().unwrap();
        if let Some(cert) = certs.get(&name.to_ascii_lowercase()) {
            return Some(cert.clone());
        }
        certs
            .iter()
            .find(|(domain, _)| name_matches(domain, name))
            .map(|(_, cert)| cert.clone())
    }
}

fn spawn_tailscale_cert_fetch(
    engine: &Arc<ServiceManager>,
    provider: Arc<TailscaleCertProvider>,
    tag: String,
) {
    let weak = Arc::downgrade(engine);
    runtime::spawn_scoped(async move {
        loop {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            let fetched = async {
                let node = engine.host().tailscale_node(&provider.endpoint_tag).await?;
                let status = node.status().await?;
                if status.cert_domains.is_empty() {
                    return Err(msg(format!(
                        "tailscale endpoint {} has no cert domains yet (state: {})",
                        provider.endpoint_tag, status.state
                    )));
                }
                // Build the replacement table first: a
                // partial fetch failure must not leave a
                // mixed old/new table (or drop domains the
                // endpoint no longer lists only on success).
                let mut fresh = HashMap::new();
                for domain in &status.cert_domains {
                    let (cert_pem, key_pem) = node.cert_pair(domain).await?;
                    let certified = certified_key(&cert_pem, &key_pem)?;
                    fresh.insert(domain.to_ascii_lowercase(), certified);
                }
                let count = fresh.len();
                *provider.certs.write().unwrap() = fresh;
                Ok::<usize, CoreError>(count)
            }
            .await;
            match fetched {
                Ok(count) => {
                    engine.log_tagged(
                        common::LogLevel::Info,
                        &common::instance_log_tag("certificate-provider", "tailscale", &tag),
                        format!(
                            "certificate-provider/tailscale[{tag}]: updated {count} certificate(s) from endpoint {}",
                            provider.endpoint_tag
                        ),
                    );
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
                Err(error) => {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("certificate-provider", "tailscale", &tag),
                        format!("certificate-provider/tailscale[{tag}]: {error} (retrying)"),
                    );
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            }
        }
    });
}

impl ServiceManager {
    /// Create + start all certificate providers: top-level
    /// (box.go Create, manager Start), inline
    /// tls.certificate_provider (manager.Resolve) and legacy
    /// tls.acme (std_server.go startACME, ManageSync).
    /// Origin CA issuance blocks startup when no usable cache
    /// exists (service/origin_ca Start); ACME top-level/inline
    /// obtains asynchronously (ManageAsync), legacy ACME
    /// synchronously (ManageSync).
    pub async fn start_certificate_providers(self: &Arc<Self>) -> Result<(), CoreError> {
        let mut registered: Vec<String> = Vec::new();
        let result = self
            .start_certificate_providers_inner(&mut registered)
            .await;
        if result.is_err() {
            // Partial startup rollback: providers registered
            // by this failed start must not stay resolvable.
            for key in &registered {
                tls::cert_provider::unregister_for_scope(self.scope.id(), key);
            }
        }
        result
    }

    async fn start_certificate_providers_inner(
        self: &Arc<Self>,
        registered: &mut Vec<String>,
    ) -> Result<(), CoreError> {
        struct Job {
            options: CertificateProvider,
            registry_key: String,
            legacy_acme: bool,
        }
        let mut jobs: Vec<Job> = Vec::new();
        for provider in &self.options.certificate_providers {
            jobs.push(Job {
                options: provider.clone(),
                registry_key: provider.tag.clone(),
                legacy_acme: false,
            });
        }
        for tls in self.options.all_inbound_tls() {
            if let Some(CertificateProviderRef::Inline(provider)) = &tls.certificate_provider {
                let key = inline_key(provider);
                if !jobs.iter().any(|job| job.registry_key == key) {
                    jobs.push(Job {
                        options: (**provider).clone(),
                        registry_key: key,
                        legacy_acme: false,
                    });
                }
            }
            if let Some(provider) = &tls.acme {
                let key = inline_key(provider);
                if !jobs.iter().any(|job| job.registry_key == key) {
                    jobs.push(Job {
                        options: (**provider).clone(),
                        registry_key: key,
                        legacy_acme: true,
                    });
                }
            }
        }
        for mut job in jobs {
            // C4: official constructor validation +
            // normalization at provider construction.
            job.options
                .validate_construction(job.legacy_acme)
                .map_err(|error| msg(error.to_string()))?;
            if job.options.provider_type == "tailscale" {
                // protocol/tailscale/certificate_provider.go:
                // no storage/http client; pairs are fetched
                // from the endpoint node in the background
                // (the endpoint itself starts lazily, and
                // authentication may still be pending).
                let provider = Arc::new(TailscaleCertProvider {
                    endpoint_tag: job.options.endpoint.clone(),
                    certs: RwLock::new(HashMap::new()),
                });
                tls::cert_provider::register_for_scope(
                    self.scope.id(),
                    &job.registry_key,
                    provider.clone(),
                );
                registered.push(job.registry_key.clone());
                spawn_tailscale_cert_fetch(self, provider, job.options.tag.clone());
                continue;
            }
            // service/acme + origin_ca constructors resolve the
            // http_client at creation; empty means a fresh
            // direct transport (manager.ResolveTransport).
            let transport = self
                .host()
                .resolve_http_client_direct(&job.options.http_client)
                .map_err(|e| {
                    msg(format!(
                        "create {} provider http client: {e}",
                        job.options.provider_type
                    ))
                })?;
            let state = Arc::new(ProviderState {
                storage: ProviderStorage::new(&job.options),
                options: job.options,
                transport,
                current: RwLock::new(None),
                leaf: RwLock::new(None),
                challenge_certs: RwLock::new(HashMap::new()),
                http_tokens: Arc::new(Mutex::new(HashMap::new())),
                listeners_started: Mutex::new(false),
                challenge_admission: Arc::new(tokio::sync::Semaphore::new(32)),
                obtain_lock: tokio::sync::Mutex::new(()),
                ari_renew_at: Mutex::new(None),
            });
            state.storage.ensure_dir().map_err(|e| {
                msg(format!(
                    "create {} data directory: {e}",
                    state.options.provider_type
                ))
            })?;
            tls::cert_provider::register_for_scope(
                self.scope.id(),
                &job.registry_key,
                state.clone(),
            );
            registered.push(job.registry_key.clone());
            let cached = state.load_cached();
            if state.options.provider_type == "cloudflare-origin-ca" {
                if !cached {
                    obtain_and_store(self, &state).await?;
                } else if state.needs_obtain() {
                    if let Err(error) = obtain_and_store(self, &state).await {
                        self.log_tagged(
                            common::LogLevel::Warn,
                            &common::instance_log_tag(
                                "certificate-provider",
                                &state.options.provider_type,
                                &state.options.tag,
                            ),
                            format!("renew cached Cloudflare Origin CA certificate: {error}"),
                        );
                    }
                }
            } else if job.legacy_acme {
                // common/tls/acme.go Start: ManageSync.
                if state.needs_obtain() {
                    obtain_and_store(self, &state).await?;
                }
            } else if state.needs_obtain() {
                // service/acme Start: ManageAsync.
                let engine = self.clone();
                let state = state.clone();
                runtime::spawn_scoped(async move {
                    if let Err(error) = obtain_and_store(&engine, &state).await {
                        engine.log_tagged(
                            common::LogLevel::Error,
                            &common::instance_log_tag(
                                "certificate-provider",
                                &state.options.provider_type,
                                &state.options.tag,
                            ),
                            format!(
                                "certificate-provider/acme[{}]: obtain certificate: {error}",
                                state.options.tag
                            ),
                        );
                    }
                });
            }
            spawn_renewal(Arc::downgrade(self), state);
        }
        Ok(())
    }
}

// Phase 2b: inline provider key computation moved here from
// tls::cert_provider (engine resolves provider definitions
// to registry keys and injects them into common TLS fields).
/// Synthetic registry key for an inline provider definition:
/// SHA-256 over the complete normalized non-secret
/// configuration. Secrets are deliberately excluded
/// (explicit design: credential rotation reuses the
/// runtime/storage identity); every non-secret field —
/// including dns01 override_domain and http_client —
/// participates, so changing one cannot collide with a
/// differently-configured runtime.
pub fn inline_key(provider: &CertificateProvider) -> String {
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
        Some(common::HttpClientRef::Tag(tag)) => field("http_client.tag", tag),
        Some(common::HttpClientRef::Inline(client)) => {
            field("http_client.inline", &format!("{client:?}"))
        }
    }
    let digest = sha2::Sha256::digest(canonical.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("\u{1}inline:{hex}")
}

#[cfg(test)]
mod inline_key_tests {
    use super::*;

    fn provider() -> common::CertificateProvider {
        let options = option::parse(
            r#"{"inbounds":[{"type":"trojan","tag":"in","listen_port":443,
                "tls":{"enabled":true,"certificate_provider":{
                    "type":"acme","domain":["example.com"],
                    "dns01_challenge":{"provider":"cloudflare",
                        "api_token":"token-a"}}}}]}"#,
        )
        .unwrap();
        match &options.all_inbound_tls()[0].certificate_provider {
            Some(common::CertificateProviderRef::Inline(provider)) => (**provider).clone(),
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
        changed.http_client = Some(common::HttpClientRef::Tag("download".to_string()));
        assert_ne!(base_key, inline_key(&changed), "http_client tag");
        let mut changed = base;
        changed.http_client = Some(common::HttpClientRef::Inline(Box::default()));
        assert_ne!(base_key, inline_key(&changed), "http_client inline");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certified_key_rejects_mismatched_pair() {
        // 81: cert A + key B must error at load, not handshake.
        let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert_a = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .unwrap()
            .self_signed(&key_a)
            .unwrap();
        let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        assert!(certified_key(&cert_a.pem(), &key_a.serialize_pem()).is_ok());
        let err = certified_key(&cert_a.pem(), &key_b.serialize_pem())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match"), "{err}");
    }

    #[tokio::test]
    async fn dns01_record_drop_cleans_up_and_txt_answers_validated() {
        // RAII: dropping (propagation failure / cancel) runs
        // cleanup exactly once.
        let cleaned = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let counter = cleaned.clone();
            let _record = Dns01Record {
                cleanup: Some(Box::new(move || {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Box::pin(async { Ok(()) })
                })),
                engine: std::sync::Weak::new(),
            };
        }
        // Drop spawns the cleanup; let it run.
        for _ in 0..50 {
            if cleaned.load(std::sync::atomic::Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(cleaned.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Build a TXT response for _acme-challenge.example.com.
        fn name_wire(name: &str) -> Vec<u8> {
            let mut out = Vec::new();
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out
        }
        let qname = "_acme-challenge.example.com";
        let mut packet = Vec::new();
        packet.extend_from_slice(&0x1234u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
        packet.extend(name_wire(qname));
        packet.extend_from_slice(&[0, 16, 0, 1]);
        packet.extend_from_slice(&[0xc0, 0x0c]); // owner = question
        packet.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3]);
        packet.extend_from_slice(b"abc");
        assert_eq!(
            parse_txt_answers(&packet, 0x1234, qname),
            vec!["abc".to_string()]
        );
        // Wrong ID, QR clear, RCODE, wrong question: rejected.
        assert!(parse_txt_answers(&packet, 0x9999, qname).is_empty());
        let mut bad = packet.clone();
        bad[2] = 0x01;
        assert!(parse_txt_answers(&bad, 0x1234, qname).is_empty());
        let mut bad = packet.clone();
        bad[3] = 0x83;
        assert!(parse_txt_answers(&bad, 0x1234, qname).is_empty());
        assert!(parse_txt_answers(&packet, 0x1234, "other.example.com").is_empty());
        let mut bad = packet.clone();
        bad[2] |= 0x02; // TC
        assert!(parse_txt_answers(&bad, 0x1234, qname).is_empty());
        // Retry-After delta + HTTP-date (past date = 0).
        assert_eq!(parse_retry_after("30"), Some(Duration::from_secs(30)));
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("soon"), None);
    }

    #[test]
    fn store_is_atomic_and_preserves_previous_on_failure() {
        // 64: version-dir + pointer switch; a failed store
        // must not destroy the previous certificate, and
        // private keys are 0600 from creation.
        let dir = std::env::temp_dir().join(format!(
            "nc-cert-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let storage = ProviderStorage {
            dir: dir.clone(),
            names_key: "example_com".to_string(),
        };
        storage.store("CERT1", "KEY1", &json!({"v": 1})).unwrap();
        assert_eq!(
            storage.load(),
            Some(("CERT1".to_string(), "KEY1".to_string()))
        );
        storage.store("CERT2", "KEY2", &json!({"v": 2})).unwrap();
        assert_eq!(
            storage.load(),
            Some(("CERT2".to_string(), "KEY2".to_string()))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(storage.key_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Force the next store to fail before the switch:
        // versions path becomes a regular file.
        let versions = dir.join("example_com.versions");
        std::fs::remove_dir_all(&versions).unwrap();
        std::fs::write(&versions, b"blocked").unwrap();
        assert!(storage.store("CERT3", "KEY3", &json!({"v": 3})).is_err());
        assert_eq!(
            storage.load(),
            Some(("CERT2".to_string(), "KEY2".to_string())),
            "failed store destroyed previous certificate"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keys_jwk_thumbprint_and_pem_roundtrip() {
        for kind in [
            KeyKind::Ed25519,
            KeyKind::P256,
            KeyKind::P384,
            KeyKind::Rsa2048,
        ] {
            let key = SigningKey::generate(kind).unwrap();
            assert_eq!(key.kind, kind);
            let jwk = key.jwk();
            assert!(jwk["kty"].is_string());
            assert_eq!(key.thumbprint().len(), 43);
            let signature = key.sign_jws(b"hello").unwrap();
            match kind {
                KeyKind::Ed25519 => assert_eq!(signature.len(), 64),
                KeyKind::P256 => assert_eq!(signature.len(), 64),
                KeyKind::P384 => assert_eq!(signature.len(), 96),
                _ => assert_eq!(signature.len(), 256),
            }
            let restored = SigningKey::from_pem(&key.to_pem()).unwrap();
            assert_eq!(restored.thumbprint(), key.thumbprint());
            // CSR carries SANs and verifies through rcgen.
            let csr = build_csr(
                &key,
                &["example.test".to_string(), "203.0.113.7".to_string()],
            )
            .unwrap();
            let parsed = rcgen::CertificateSigningRequestParams::from_der(
                &rustls::pki_types::CertificateSigningRequestDer::from(csr),
            )
            .unwrap();
            assert_eq!(parsed.params.subject_alt_names.len(), 2);
        }
    }

    #[test]
    fn tls_alpn_challenge_certificate_shape() {
        let certified = tls_alpn_challenge_cert("example.test", "tok.thumbprint").unwrap();
        let leaf = parse_leaf(certified.cert[0].as_ref()).unwrap();
        assert_eq!(leaf.dns_names, ["example.test"]);
        let (_, cert) = x509_parser::parse_x509_certificate(certified.cert[0].as_ref()).unwrap();
        let ext = cert
            .extensions()
            .iter()
            .find(|ext| ext.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier extension");
        assert!(ext.critical);
        let (_, content, _) = der_read(ext.value).unwrap();
        assert_eq!(content, sha256(b"tok.thumbprint").as_slice());
    }

    #[test]
    fn renewal_window_and_rfc3339() {
        let leaf = LeafInfo {
            not_before: 0,
            not_after: 90 * 86400,
            dns_names: vec![],
            ip_names: vec![],
            common_name: String::new(),
            public_key_oid: vec![],
            serial_der: vec![],
        };
        assert_eq!(renew_before(&leaf), 30 * 86400);
        assert!(!should_renew(&leaf, 59 * 86400));
        assert!(should_renew(&leaf, 60 * 86400));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339("2026-12-20T17:00:00+08:00"),
            parse_rfc3339("2026-12-20T09:00:00Z")
        );
        // 79: wildcard matching is one-directional (SAN
        // pattern -> requested name), never the reverse.
        assert!(!name_matches("a.example.test", "*.example.test"));
        assert!(name_matches("*.example.test", "*.example.test"));
        // 80: not-yet-valid leaf needs obtain/renewal.
        let future = LeafInfo {
            not_before: 100 * 86400,
            not_after: 190 * 86400,
            ..LeafInfo {
                not_before: 0,
                not_after: 0,
                dns_names: vec![],
                ip_names: vec![],
                common_name: String::new(),
                public_key_oid: vec![],
                serial_der: vec![],
            }
        };
        assert!(should_renew(&future, 50 * 86400));
        assert!(name_matches("*.example.test", "a.example.test"));
        assert!(!name_matches("*.example.test", "a.b.example.test"));
        assert!(!name_matches("*.example.test", "example.test"));
    }

    /// Origin CA wire: CSR + Bearer auth + envelope parsing +
    /// issued-certificate matching (service/origin_ca).
    fn provider() -> common::CertificateProvider {
        let options = option::parse(
            r#"{"inbounds":[{"type":"trojan","tag":"in","listen_port":443,
                "tls":{"enabled":true,"certificate_provider":{
                    "type":"acme","domain":["example.com"],
                    "dns01_challenge":{"provider":"cloudflare",
                        "api_token":"token-a"}}}}]}"#,
        )
        .unwrap();
        match &options.all_inbound_tls()[0].certificate_provider {
            Some(common::CertificateProviderRef::Inline(provider)) => (**provider).clone(),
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
        changed.http_client = Some(common::HttpClientRef::Tag("download".to_string()));
        assert_ne!(base_key, inline_key(&changed), "http_client tag");
        let mut changed = base;
        changed.http_client = Some(common::HttpClientRef::Inline(Box::default()));
        assert_ne!(base_key, inline_key(&changed), "http_client inline");
    }
}
