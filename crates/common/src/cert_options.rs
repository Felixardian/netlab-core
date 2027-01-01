//! Certificate provider declarations (option/acme.go,
//! option/origin_ca.go, option/certificate_provider.go).
//! Sunk from option (Builder convergence B6): the
//! inbound TLS wrapper and endpoint server options carry
//! them, so they live with the other stable types;
//! option parses JSON into them and re-exports old paths.
//! validate_construction returns the message text;
//! callers wrap it (same text as before).

use crate::HttpClientRef;

fn invalid(msg: impl Into<String>) -> String {
    msg.into()
}

/// Secret config value (account_key / api_token / DNS
/// credentials / EAB mac_key): stored for the provider
/// runtime, Debug always redacted so it cannot leak through
/// logs or error messages.
#[derive(Clone, Default)]
pub struct SecretString(pub String);

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() {
            "\"\""
        } else {
            "\"<redacted>\""
        })
    }
}

impl SecretString {
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

/// `option/acme.go` ACMEProviderDNS01ChallengeOptions (+ the
/// legacy `option/tls_acme.go` form, which shares the provider
/// credential fields but has no ttl/propagation/resolvers/
/// override_domain).
#[derive(Debug, Clone, Default)]
pub struct AcmeDns01Options {
    /// alidns / cloudflare / acmedns.
    pub provider: String,
    pub ttl: Option<String>,
    pub propagation_delay: Option<String>,
    pub propagation_timeout: Option<String>,
    pub resolvers: Vec<String>,
    pub override_domain: String,
    // alidns
    pub access_key_id: String,
    pub access_key_secret: SecretString,
    pub region_id: String,
    pub security_token: SecretString,
    // cloudflare
    pub api_token: SecretString,
    pub zone_token: SecretString,
    // acmedns
    pub username: String,
    pub password: SecretString,
    pub subdomain: String,
    pub server_url: String,
}

/// One `certificate_providers[]` entry with deep per-type
/// fields (field lists `option/acme.go`, `option/origin_ca.go`,
/// `option/tailscale.go` TailscaleCertificateProviderOptions).
/// Parsing keeps only what official option unmarshal checks
/// (unknown type/fields, key_type/request_type/validity and
/// dns01 provider enums); constructor validation and
/// normalization live in `validate_construction`, called when
/// the engine constructs the provider like official
/// `service/acme/service.go` / `service/origin_ca/service.go`
/// / `protocol/tailscale/certificate_provider.go`
/// NewCertificateProvider (C4). Runtimes:
/// service::cert_provider (acme, cloudflare-origin-ca, and
/// tailscale via the Rust Tailscale endpoint).
#[derive(Debug, Clone, Default)]
pub struct CertificateProvider {
    pub provider_type: String,
    pub tag: String,
    /// acme / cloudflare-origin-ca domains (origin-ca:
    /// normalized, deduplicated, sorted upstream).
    pub domain: Vec<String>,
    pub data_directory: String,
    // acme
    pub default_server_name: String,
    pub email: String,
    /// Normalized ACME directory: "letsencrypt" (default),
    /// "zerossl", or the custom https:// URL.
    pub acme_provider: String,
    pub account_key: SecretString,
    pub disable_http_challenge: bool,
    pub disable_tls_alpn_challenge: bool,
    pub alternative_http_port: u16,
    pub alternative_tls_port: u16,
    pub external_account_key_id: String,
    pub external_account_mac_key: SecretString,
    pub dns01: Option<AcmeDns01Options>,
    /// Normalized key_type ("" = certmagic default).
    pub key_type: String,
    pub profile: String,
    // cloudflare-origin-ca (defaults applied upstream:
    // request_type origin-rsa, requested_validity 5475)
    pub api_token: SecretString,
    pub origin_ca_key: SecretString,
    pub request_type: String,
    pub requested_validity: u16,
    // tailscale
    pub endpoint: String,
    pub http_client: Option<HttpClientRef>,
}

/// `option/certificate_provider.go` CertificateProviderOptions:
/// a string is a shared tag reference into top-level
/// `certificate_providers`, an object is an inline provider
/// definition (its `tag` field is discarded upstream; the
/// runtime registers it under a synthetic key).
#[derive(Debug, Clone)]
pub enum CertificateProviderRef {
    Tag(String),
    Inline(Box<CertificateProvider>),
}

impl CertificateProvider {
    /// One-line normalized summary for explicit startup
    /// errors (no secret values).
    pub fn summary(&self) -> String {
        match self.provider_type.as_str() {
            "acme" => format!(
                "certificate_provider acme[{}] unimplemented (domain={}, provider={}, key_type={})",
                self.tag,
                self.domain.join(","),
                self.acme_provider,
                if self.key_type.is_empty() {
                    "default"
                } else {
                    &self.key_type
                }
            ),
            "cloudflare-origin-ca" => format!(
                "certificate_provider cloudflare-origin-ca[{}] unimplemented (domain={}, request_type={}, requested_validity={})",
                self.tag,
                self.domain.join(","),
                self.request_type,
                self.requested_validity
            ),
            "tailscale" => format!(
                "certificate_provider tailscale[{}] unimplemented (endpoint={})",
                self.tag, self.endpoint
            ),
            other => format!("certificate_provider {other}[{}] unimplemented", self.tag),
        }
    }
}

impl CertificateProvider {
    /// Constructor-time validation + normalization (C4),
    /// mirroring official NewCertificateProvider
    /// (service/acme, service/origin_ca,
    /// protocol/tailscale/certificate_provider.go) and, with
    /// `legacy_acme`, common/tls/acme.go startACME for
    /// tls.acme. The engine calls this when constructing a
    /// provider; parsing alone accepts these configs, like
    /// official option unmarshal. Idempotent: a normalized
    /// provider validates again unchanged.
    pub fn validate_construction(&mut self, legacy_acme: bool) -> Result<(), String> {
        match self.provider_type.as_str() {
            "acme" => {
                if self.domain.is_empty() {
                    return Err(invalid("missing domain"));
                }
                self.acme_provider = match self.acme_provider.as_str() {
                    "" | "letsencrypt" => "letsencrypt".to_string(),
                    "zerossl" => "zerossl".to_string(),
                    url if url.starts_with("https://") => url.to_string(),
                    other => {
                        return Err(invalid(if legacy_acme {
                            // startACME error text (lowercase).
                            format!("unsupported acme provider: {other}")
                        } else {
                            format!("unsupported ACME provider: {other}")
                        }));
                    }
                };
                if !legacy_acme
                    && self.acme_provider == "zerossl"
                    && self.external_account_key_id.is_empty()
                    && self.email.trim().is_empty()
                    && self.account_key.is_empty()
                {
                    return Err(invalid(
                        "email is required to use the ZeroSSL ACME endpoint without external_account or account_key",
                    ));
                }
                if let Some(dns01) = &self.dns01 {
                    validate_acme_dns01_construction(dns01)?;
                }
                if self.profile.is_empty()
                    && self.acme_provider == "letsencrypt"
                    && self
                        .domain
                        .iter()
                        .any(|d| d.parse::<std::net::IpAddr>().is_ok())
                {
                    // IP domains on Let's Encrypt default to
                    // the shortlived profile.
                    self.profile = "shortlived".to_string();
                }
                Ok(())
            }
            "cloudflare-origin-ca" => {
                // service/origin_ca normalizeHostnames.
                let mut domains: Vec<String> = Vec::new();
                for hostname in &self.domain {
                    let trimmed = hostname.trim();
                    let hostname = trimmed.strip_suffix('.').unwrap_or(trimmed).to_lowercase();
                    if hostname.is_empty() {
                        return Err(invalid("hostname is empty"));
                    }
                    if hostname.parse::<std::net::IpAddr>().is_ok() {
                        return Err(invalid(format!(
                            "hostname cannot be an IP address: {hostname}"
                        )));
                    }
                    if hostname.contains('*') {
                        if !hostname.starts_with("*.") || hostname.matches('*').count() != 1 {
                            return Err(invalid(format!("invalid wildcard hostname: {hostname}")));
                        }
                        if !hostname[2..].contains('.') {
                            return Err(invalid(format!(
                                "wildcard hostname must cover a multi-label domain: {hostname}"
                            )));
                        }
                    }
                    if !domains.contains(&hostname) {
                        domains.push(hostname);
                    }
                }
                domains.sort();
                if domains.is_empty() {
                    return Err(invalid("missing domain"));
                }
                self.domain = domains;
                self.api_token = SecretString(self.api_token.0.trim().to_string());
                self.origin_ca_key = SecretString(self.origin_ca_key.0.trim().to_string());
                if self.api_token.is_empty() && self.origin_ca_key.is_empty() {
                    return Err(invalid("api_token or origin_ca_key is required"));
                }
                if !self.api_token.is_empty() && !self.origin_ca_key.is_empty() {
                    return Err(invalid(
                        "api_token and origin_ca_key are mutually exclusive",
                    ));
                }
                if self.request_type.is_empty() {
                    self.request_type = "origin-rsa".to_string();
                }
                if self.requested_validity == 0 {
                    self.requested_validity = 5475;
                }
                Ok(())
            }
            "tailscale" => {
                if self.endpoint.is_empty() {
                    return Err(invalid("missing tailscale endpoint tag"));
                }
                Ok(())
            }
            other => Err(invalid(format!(
                "unknown certificate provider type: {other}"
            ))),
        }
    }
}

/// service/acme newDNSSolver checks, deferred from parse (C4):
/// duration bounds (negative ttl/propagation_delay,
/// propagation_timeout < -1s) and acmedns credentials.
fn validate_acme_dns01_construction(dns01: &AcmeDns01Options) -> Result<(), String> {
    for (key, raw) in [
        ("ttl", &dns01.ttl),
        ("propagation_delay", &dns01.propagation_delay),
        ("propagation_timeout", &dns01.propagation_timeout),
    ] {
        let Some(raw) = raw.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        let negative = raw.strip_prefix('-');
        let magnitude = negative.unwrap_or(raw);
        if crate::parse_duration(magnitude).is_none() {
            return Err(invalid(format!(
                "certificate_providers[].dns01_challenge: invalid {key}: {raw}"
            )));
        }
        if negative.is_some() {
            let too_negative = key != "propagation_timeout"
                || crate::parse_duration(magnitude)
                    .is_some_and(|d| d > std::time::Duration::from_secs(1));
            if too_negative {
                return Err(invalid(format!("invalid ACME DNS01 {key}: {raw}")));
            }
        }
    }
    if dns01.provider == "acmedns" {
        for (key, value) in [
            ("username", dns01.username.as_str()),
            ("password", dns01.password.0.as_str()),
            ("subdomain", dns01.subdomain.as_str()),
            ("server_url", dns01.server_url.as_str()),
        ] {
            if value.is_empty() {
                return Err(invalid(format!("ACME-DNS {key} cannot be empty")));
            }
        }
    }
    Ok(())
}
