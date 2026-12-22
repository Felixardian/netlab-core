//! Top-level sections beyond inbounds/outbounds: log, ntp,
//! certificate(+providers), http_clients, network_namespaces,
//! services, experimental.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `option/options.go` (`LogOptions`, top-level `_Options`,
//!   duplicate-tag checks for certificate providers / http clients).
//! - `option/ntp.go` (`NTPOptions`: enabled/interval/write_to_system
//!   + ServerOptions + DialerOptions).
//! - `option/certificate.go`, `option/certificate_provider.go`
//!   (types acme / cloudflare-origin-ca / tailscale from
//!   `include/registry.go` CertificateProviderRegistry;
//!   fields `option/acme.go`, `option/origin_ca.go`).
//! - `option/http.go` (`HTTPClient`: tag/engine/version/headers +
//!   HTTP2/QUIC windows + outbound TLS + dialer).
//! - `option/netns.go` (default: path; unshare: pid_file).
//! - `option/service.go` + `include/registry.go` ServiceRegistry:
//!   api (`option/api.go`), resolved (`option/resolved.go`),
//!   ssm-api (`option/ssmapi.go`), derp (`option/tailscale.go`
//!   DERPServiceOptions), hysteria-realm (`option/hysteria2.go`),
//!   oom-killer (`option/oom_killer.go`), usbip-server/-client
//!   (`option/usbip.go`). Listen fields: `option/inbound.go`
//!   ListenOptions; `tls` container: `option/tls.go`
//!   InboundTLSOptionsContainer.
//! - `option/experimental.go` (cache_file / clash_api / v2ray_api /
//!   debug; `option/debug.go` DebugOptions).
//! - SBR/reF1nd extensions (Felixardian/sing-box branch SBR):
//!   experimental observability/urltest_unified_delay and clash_api
//!   external_ui_http_client / external_ui_update_interval /
//!   external_ui_download_timeout (kernel extension: bounds
//!   the synchronous external_ui download; absent/0 = no cap,
//!   upstream behavior)
//!   (`option/experimental.go`). The SBR http_rewrite/mitm/scripts/
//!   modules extension was removed from this kernel (2026-12-20,
//!   user decision): official sing-box has no such fields, and a
//!   non-empty value now errors explicitly at parse instead of
//!   being silently ignored (see parse_experimental).
//!   services ccm/ocm still exist in SBR (`option/ccm.go`,
//!   `option/ocm.go`) although official removed them in 1.14.10
//!   (`option/service.go` rejects them at parse time) — SBR wins
//!   here, they are modeled and error as unimplemented at startup.
//!
//! Modeling policy: every known field is accepted and validated
//! (unknown fields are parse errors). Sections whose runtime is not
//! ported yet are NOT rejected here; the engine collects them and
//! fails startup listing all of them (see engine services module),
//! so a config is never silently accepted with no effect.

use crate::inbound::{parse_inbound_tls, parse_listen};
use crate::{
    check_keys, get_bool, get_bool_opt, get_i64_opt, get_str, get_str_list, get_u16, invalid,
    obj_of, opt_resolver, parse_dialer_options, parse_duration, parse_headers, parse_memory_bytes,
    parse_quic, parse_tls, ConfigError, DomainResolver, InboundTlsOptions, ListenOptions,
    QuicOptions, TlsOptions,
};
use serde_json::{Map, Value};

/// `option/options.go` LogOptions. Level names: `log/level.go`
/// ParseLevel (empty = info upstream, `log/log.go` New).
#[derive(Debug, Clone, Default)]
pub struct LogOptions {
    pub disabled: bool,
    pub level: Option<String>,
    pub output: Option<String>,
    pub timestamp: bool,
}

pub const LOG_LEVELS: &[&str] = &[
    "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic",
];

pub(crate) fn parse_log(v: &Value) -> Result<LogOptions, ConfigError> {
    let obj = obj_of(v, "log")?;
    check_keys(obj, &["disabled", "level", "output", "timestamp"], "log")?;
    if get_bool(obj, "disabled") {
        // log/log.go New: disabled returns the NOP factory before
        // parsing level or opening output.
        return Ok(LogOptions {
            disabled: true,
            ..Default::default()
        });
    }
    let level = get_str(obj, "level").filter(|s| !s.is_empty());
    if let Some(level) = &level {
        if !LOG_LEVELS.contains(&level.as_str()) {
            // log/level.go ParseLevel error text.
            return Err(invalid(format!("unknown log level: {level}")));
        }
    }
    Ok(LogOptions {
        disabled: false,
        level,
        output: get_str(obj, "output").filter(|s| !s.is_empty()),
        timestamp: get_bool(obj, "timestamp"),
    })
}

/// `option/ntp.go` NTPOptions (+ ServerOptions + DialerOptions).
#[derive(Debug, Clone, Default)]
pub struct NtpOptions {
    pub enabled: bool,
    pub interval: Option<String>,
    pub write_to_system: bool,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub detour: Option<String>,
    pub domain_resolver: Option<String>,
    /// Legacy dialer domain_strategy / domain_resolver.strategy.
    pub domain_strategy: Option<String>,
    pub dialer: platform::DialerOptions,
}

impl NtpOptions {
    /// sing `common/ntp` NewService: an empty/invalid server
    /// defaults to `time.apple.com` (never a startup error).
    pub fn server_or_default(&self) -> &str {
        self.server
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("time.apple.com")
    }

    /// sing `common/ntp` NewService: port 0 defaults to 123.
    pub fn server_port_or_default(&self) -> u16 {
        match self.server_port {
            Some(port) if port != 0 => port,
            _ => 123,
        }
    }

    /// sing `common/ntp` NewService: interval <= 0 (unset, "0",
    /// or negative) defaults to 30 minutes; a positive interval
    /// is used as-is.
    pub fn interval_or_default(&self) -> std::time::Duration {
        self.interval
            .as_deref()
            .and_then(parse_duration)
            .filter(|d| !d.is_zero())
            .unwrap_or(std::time::Duration::from_secs(30 * 60))
    }
}

const DIALER_KEYS: &[&str] = &[
    "detour",
    "domain_resolver",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "protect_path",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "domain_strategy",
    "tcp_keep_alive_count",
    "udp_gso",
];

fn domain_resolver_tag(obj: &Map<String, Value>) -> Option<String> {
    // An empty server tag is "no explicit resolver" upstream
    // (`common/dialer` NewWithOptions checks Server != "").
    match obj.get("domain_resolver") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Object(o)) => get_str(o, "server"),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

pub(crate) fn parse_ntp(v: &Value) -> Result<NtpOptions, ConfigError> {
    let obj = obj_of(v, "ntp")?;
    let mut allowed: Vec<&str> = vec![
        "enabled",
        "interval",
        "write_to_system",
        "server",
        "server_port",
    ];
    allowed.extend_from_slice(DIALER_KEYS);
    check_keys(obj, &allowed, "ntp")?;
    // badoption.Duration accepts negative values; sing
    // `common/ntp` NewService maps interval <= 0 to 30m, so a
    // negative interval is stored as unset (same effective
    // value) instead of a parse error.
    let interval = match get_str(obj, "interval") {
        Some(interval) if parse_duration(&interval).is_some() => Some(interval),
        Some(interval)
            if interval
                .strip_prefix('-')
                .is_some_and(|rest| parse_duration(rest).is_some()) =>
        {
            None
        }
        Some(interval) => {
            return Err(invalid(format!("ntp: invalid interval: {interval}")));
        }
        None => None,
    };
    Ok(NtpOptions {
        enabled: get_bool(obj, "enabled"),
        interval,
        write_to_system: get_bool(obj, "write_to_system"),
        server: get_str(obj, "server").filter(|s| !s.is_empty()),
        server_port: get_u16(obj, "server_port"),
        // Empty detour is "no detour" upstream
        // (`common/dialer` NewWithOptions checks Detour != "").
        detour: get_str(obj, "detour").filter(|s| !s.is_empty()),
        domain_resolver: domain_resolver_tag(obj),
        domain_strategy: opt_resolver(obj)?.and_then(|r| r.strategy),
        dialer: parse_dialer_options(obj, "ntp")?,
    })
}

/// `option/certificate.go` CertificateOptions. Runtime:
/// transport::cert_store (official `common/certificate/store.go`).
#[derive(Debug, Clone, Default)]
pub struct CertificateOptions {
    /// None (unset/empty) / "system" / "mozilla" / "chrome" /
    /// "none"; unset means "system" upstream
    /// (`option/certificate.go` UnmarshalJSON).
    pub store: Option<String>,
    pub certificate: Vec<String>,
    pub certificate_path: Vec<String>,
    pub certificate_directory_path: Vec<String>,
}

impl CertificateOptions {
    pub fn store_kind(&self) -> &str {
        self.store.as_deref().unwrap_or("system")
    }

    pub fn has_custom_roots(&self) -> bool {
        !self.certificate.is_empty()
            || !self.certificate_path.is_empty()
            || !self.certificate_directory_path.is_empty()
    }
}

pub(crate) fn parse_certificate(v: &Value) -> Result<CertificateOptions, ConfigError> {
    let obj = obj_of(v, "certificate")?;
    check_keys(
        obj,
        &[
            "store",
            "certificate",
            "certificate_path",
            "certificate_directory_path",
        ],
        "certificate",
    )?;
    let store = get_str(obj, "store").filter(|s| !s.is_empty());
    if let Some(store) = &store {
        if !["system", "mozilla", "chrome", "none"].contains(&store.as_str()) {
            // common/certificate/store.go NewStore error text.
            return Err(invalid(format!("unknown certificate store: {store}")));
        }
    }
    Ok(CertificateOptions {
        store,
        certificate: get_str_list(obj, "certificate"),
        certificate_path: get_str_list(obj, "certificate_path"),
        certificate_directory_path: get_str_list(obj, "certificate_directory_path"),
    })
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
/// engine::cert_provider (acme, cloudflare-origin-ca, and
/// tailscale via the tsnet sidecar endpoint).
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
    pub fn validate_construction(&mut self, legacy_acme: bool) -> Result<(), ConfigError> {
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
fn validate_acme_dns01_construction(dns01: &AcmeDns01Options) -> Result<(), ConfigError> {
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
        if parse_duration(magnitude).is_none() {
            return Err(invalid(format!(
                "certificate_providers[].dns01_challenge: invalid {key}: {raw}"
            )));
        }
        if negative.is_some() {
            let too_negative = key != "propagation_timeout"
                || parse_duration(magnitude).is_some_and(|d| d > std::time::Duration::from_secs(1));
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

const ACME_KEYS: &[&str] = &[
    "domain",
    "data_directory",
    "default_server_name",
    "email",
    "provider",
    "account_key",
    "disable_http_challenge",
    "disable_tls_alpn_challenge",
    "alternative_http_port",
    "alternative_tls_port",
    "external_account",
    "dns01_challenge",
    "key_type",
    "profile",
    "http_client",
];
const ORIGIN_CA_KEYS: &[&str] = &[
    "domain",
    "data_directory",
    "api_token",
    "origin_ca_key",
    "request_type",
    "requested_validity",
    "http_client",
];

fn provider_port(obj: &Map<String, Value>, key: &str) -> Result<u16, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(value) => value
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| invalid(format!("certificate_providers[]: invalid {key}"))),
    }
}

fn parse_acme_dns01(
    obj: &Map<String, Value>,
    legacy: bool,
) -> Result<Option<AcmeDns01Options>, ConfigError> {
    let Some(value) = obj.get("dns01_challenge").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let dns = obj_of(value, "certificate_providers[].dns01_challenge")?;
    // option/acme.go ACMEProviderDNS01ChallengeOptions
    // UnmarshalJSON: provider is required when the object is
    // present, unknown values error at parse time. The legacy
    // tls.acme form (option/tls_acme.go) defaults an absent
    // provider to none instead of erroring.
    let provider = get_str(dns, "provider").unwrap_or_default();
    if provider.is_empty() && legacy {
        return Ok(None);
    }
    let credential_keys: &[&str] = match provider.as_str() {
        "" => return Err(invalid("missing provider type")),
        "alidns" => &[
            "access_key_id",
            "access_key_secret",
            "region_id",
            "security_token",
        ],
        "cloudflare" => &["api_token", "zone_token"],
        "acmedns" => &["username", "password", "subdomain", "server_url"],
        other => return Err(invalid(format!("unknown provider type: {other}"))),
    };
    let mut allowed: Vec<&str> = vec!["provider"];
    if !legacy {
        allowed.extend([
            "ttl",
            "propagation_delay",
            "propagation_timeout",
            "resolvers",
            "override_domain",
        ]);
    }
    allowed.extend_from_slice(credential_keys);
    check_keys(dns, &allowed, "certificate_providers[].dns01_challenge")?;
    // Duration bounds and acmedns credential checks are
    // constructor-time upstream (service/acme newDNSSolver);
    // validate_construction re-checks the stored values (C4).
    let secret = |key: &str| SecretString(get_str(dns, key).unwrap_or_default());
    Ok(Some(AcmeDns01Options {
        provider,
        ttl: get_str(dns, "ttl").filter(|v| !v.is_empty()),
        propagation_delay: get_str(dns, "propagation_delay").filter(|v| !v.is_empty()),
        propagation_timeout: get_str(dns, "propagation_timeout").filter(|v| !v.is_empty()),
        resolvers: get_str_list(dns, "resolvers"),
        override_domain: get_str(dns, "override_domain").unwrap_or_default(),
        access_key_id: get_str(dns, "access_key_id").unwrap_or_default(),
        access_key_secret: secret("access_key_secret"),
        region_id: get_str(dns, "region_id").unwrap_or_default(),
        security_token: secret("security_token"),
        api_token: secret("api_token"),
        zone_token: secret("zone_token"),
        username: get_str(dns, "username").unwrap_or_default(),
        password: secret("password"),
        subdomain: get_str(dns, "subdomain").unwrap_or_default(),
        server_url: get_str(dns, "server_url").unwrap_or_default(),
    }))
}

fn parse_acme_provider(
    obj: &Map<String, Value>,
    out: &mut CertificateProvider,
) -> Result<(), ConfigError> {
    // Raw values: missing domain / unsupported provider /
    // ZeroSSL email are constructor errors upstream (C4).
    out.domain = get_str_list(obj, "domain");
    out.acme_provider = get_str(obj, "provider").unwrap_or_default();
    out.default_server_name = get_str(obj, "default_server_name").unwrap_or_default();
    out.email = get_str(obj, "email").unwrap_or_default();
    out.account_key = SecretString(get_str(obj, "account_key").unwrap_or_default());
    if let Some(external) = obj.get("external_account").filter(|v| !v.is_null()) {
        let external = obj_of(external, "certificate_providers[].external_account")?;
        check_keys(
            external,
            &["key_id", "mac_key"],
            "certificate_providers[].external_account",
        )?;
        out.external_account_key_id = get_str(external, "key_id").unwrap_or_default();
        out.external_account_mac_key =
            SecretString(get_str(external, "mac_key").unwrap_or_default());
    }
    out.disable_http_challenge = get_bool(obj, "disable_http_challenge");
    out.disable_tls_alpn_challenge = get_bool(obj, "disable_tls_alpn_challenge");
    out.alternative_http_port = provider_port(obj, "alternative_http_port")?;
    out.alternative_tls_port = provider_port(obj, "alternative_tls_port")?;
    out.dns01 = parse_acme_dns01(obj, false)?;
    // option/acme.go ACMEKeyType UnmarshalJSON lowercases and
    // rejects unknown values at parse time.
    let key_type = get_str(obj, "key_type").unwrap_or_default().to_lowercase();
    if !matches!(
        key_type.as_str(),
        "" | "ed25519" | "p256" | "p384" | "rsa2048" | "rsa4096"
    ) {
        return Err(invalid(format!("unknown ACME key type: {key_type}")));
    }
    out.key_type = key_type;
    out.profile = get_str(obj, "profile").unwrap_or_default();
    Ok(())
}

fn parse_origin_ca_provider(
    obj: &Map<String, Value>,
    out: &mut CertificateProvider,
) -> Result<(), ConfigError> {
    // Raw values: hostname normalization, missing domain and
    // token checks are constructor errors upstream
    // (service/origin_ca NewCertificateProvider, C4).
    out.domain = get_str_list(obj, "domain");
    out.api_token = SecretString(get_str(obj, "api_token").unwrap_or_default());
    out.origin_ca_key = SecretString(get_str(obj, "origin_ca_key").unwrap_or_default());
    // option/origin_ca.go enums lowercased and rejected at
    // unmarshal; constructor defaults origin-rsa / 5475 are
    // applied in validate_construction.
    let request_type = get_str(obj, "request_type")
        .unwrap_or_default()
        .to_lowercase();
    out.request_type = match request_type.as_str() {
        "" | "origin-rsa" | "origin-ecc" => request_type,
        other => {
            return Err(invalid(format!(
                "unsupported Cloudflare Origin CA request type: {other}"
            )))
        }
    };
    let validity = match obj.get("requested_validity") {
        None | Some(Value::Null) => 0,
        Some(value) => value
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| invalid("certificate_providers[]: invalid requested_validity"))?,
    };
    out.requested_validity = match validity {
        0 | 7 | 30 | 90 | 365 | 730 | 1095 | 5475 => validity,
        other => {
            return Err(invalid(format!(
                "unsupported Cloudflare Origin CA requested validity: {other}"
            )))
        }
    };
    Ok(())
}

pub(crate) fn parse_certificate_provider(
    v: &Value,
    index: usize,
) -> Result<CertificateProvider, ConfigError> {
    let obj = obj_of(v, "certificate_providers[]")?;
    let provider_type = get_str(obj, "type").unwrap_or_default();
    let deep: &[&str] = match provider_type.as_str() {
        "acme" => ACME_KEYS,
        "cloudflare-origin-ca" => ORIGIN_CA_KEYS,
        // option/tailscale.go TailscaleCertificateProviderOptions.
        "tailscale" => &["endpoint"],
        other => {
            return Err(invalid(format!(
                "unknown certificate provider type: {other}"
            )))
        }
    };
    let mut allowed: Vec<&str> = vec!["type", "tag"];
    allowed.extend_from_slice(deep);
    check_keys(obj, &allowed, "certificate_providers[]")?;
    let mut out = CertificateProvider {
        provider_type: provider_type.clone(),
        tag: get_str(obj, "tag").unwrap_or_else(|| index.to_string()),
        data_directory: get_str(obj, "data_directory").unwrap_or_default(),
        ..Default::default()
    };
    match provider_type.as_str() {
        "acme" => parse_acme_provider(obj, &mut out)?,
        "cloudflare-origin-ca" => parse_origin_ca_provider(obj, &mut out)?,
        "tailscale" => {
            // Missing endpoint is a constructor error
            // upstream (C4).
            out.endpoint = get_str(obj, "endpoint").unwrap_or_default();
        }
        _ => unreachable!("provider type checked above"),
    }
    if let Some(http_client) = obj.get("http_client").filter(|v| !v.is_null()) {
        out.http_client = parse_http_client_ref(http_client, "certificate_providers[]")?;
    }
    Ok(out)
}

/// Parse a `tls.certificate_provider` field
/// (`option/certificate_provider.go`): string tag or inline
/// object with a `type`. Empty string is an empty tag
/// reference upstream (IsShared, resolved by tag "").
pub(crate) fn parse_certificate_provider_ref(
    v: &Value,
) -> Result<CertificateProviderRef, ConfigError> {
    match v {
        Value::String(tag) => Ok(CertificateProviderRef::Tag(tag.clone())),
        Value::Object(obj) => {
            if get_str(obj, "type").is_none_or(|t| t.is_empty()) {
                return Err(invalid("missing certificate provider type"));
            }
            let mut provider = parse_certificate_provider(v, 0)?;
            // Inline providers have no tag upstream
            // (manager.Resolve creates with tag "").
            provider.tag = String::new();
            Ok(CertificateProviderRef::Inline(Box::new(provider)))
        }
        _ => Err(invalid(
            "certificate_provider must be a string tag or an object",
        )),
    }
}

const LEGACY_ACME_KEYS: &[&str] = &[
    "domain",
    "data_directory",
    "default_server_name",
    "email",
    "provider",
    "disable_http_challenge",
    "disable_tls_alpn_challenge",
    "alternative_http_port",
    "alternative_tls_port",
    "external_account",
    "dns01_challenge",
    "profile",
];

/// Parse legacy `tls.acme` (`option/tls_acme.go`
/// InboundACMEOptions; runtime `common/tls/acme.go` startACME:
/// no account_key/key_type/http_client, provider error text
/// differs, empty domain means no provider at all). Returns
/// None when domain is empty, mirroring std_server.go.
pub(crate) fn parse_legacy_acme(v: &Value) -> Result<Option<CertificateProvider>, ConfigError> {
    let obj = obj_of(v, "tls.acme")?;
    check_keys(obj, LEGACY_ACME_KEYS, "tls.acme")?;
    let domain = get_str_list(obj, "domain");
    if domain.is_empty() {
        return Ok(None);
    }
    let mut out = CertificateProvider {
        provider_type: "acme".to_string(),
        domain,
        data_directory: get_str(obj, "data_directory").unwrap_or_default(),
        default_server_name: get_str(obj, "default_server_name").unwrap_or_default(),
        email: get_str(obj, "email").unwrap_or_default(),
        disable_http_challenge: get_bool(obj, "disable_http_challenge"),
        disable_tls_alpn_challenge: get_bool(obj, "disable_tls_alpn_challenge"),
        alternative_http_port: provider_port(obj, "alternative_http_port")?,
        alternative_tls_port: provider_port(obj, "alternative_tls_port")?,
        profile: get_str(obj, "profile").unwrap_or_default(),
        ..Default::default()
    };
    // Raw provider: startACME validates at construction
    // (common/tls/acme.go, C4).
    out.acme_provider = get_str(obj, "provider").unwrap_or_default();
    if let Some(external) = obj.get("external_account").filter(|v| !v.is_null()) {
        let external = obj_of(external, "tls.acme.external_account")?;
        check_keys(
            external,
            &["key_id", "mac_key"],
            "tls.acme.external_account",
        )?;
        out.external_account_key_id = get_str(external, "key_id").unwrap_or_default();
        out.external_account_mac_key =
            SecretString(get_str(external, "mac_key").unwrap_or_default());
    }
    out.dns01 = parse_acme_dns01(obj, true)?;
    Ok(Some(out))
}

/// One `http_clients[]` entry (`option/http.go` HTTPClient:
/// tag/engine/version/disable_version_fallback/headers +
/// HTTP2/QUIC tuning + outbound TLS + DialerOptions).
///
/// Runtime: `engine::http_client` (common/httpclient): version
/// 0/2 = HTTP/2 with HTTP/1.1 fallback + per-authority fallback
/// memory, version 3 = HTTP/3 racing the HTTP/2 fallback after
/// `fallback_delay` (default 300ms) with broken-authority
/// backoff, version 1 = HTTP/1.1; `disable_version_fallback`
/// pins the version. Engine "apple" is the Darwin
/// URLSession transport (official apple_transport_darwin.go);
/// it errors with the official stub text on non-Apple
/// platforms, and user anchors / SPKI pins are explicit
/// errors until ported.
#[derive(Debug, Clone, Default)]
pub struct HttpClient {
    pub tag: String,
    pub engine: Option<String>,
    pub version: i64,
    pub disable_version_fallback: bool,
    pub headers: Vec<(String, String)>,
    /// option/http.go ConnectionRotationInterval: pooled
    /// HTTP/2/3 connections are retired once the transport
    /// epoch reaches this age (0/unset = never); HTTP/1
    /// rejects a non-zero value at decode.
    pub connection_rotation_interval: Option<String>,
    /// HTTP2Options + QUICOptions flattened (option/http.go);
    /// which fields are accepted depends on `version`.
    pub quic: QuicOptions,
    pub tls: Option<TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: platform::DialerOptions,
    /// Internal (option/http.go DefaultOutbound): the implicit
    /// default client dials through the default outbound
    /// (route.final, else first outbound, else implicit
    /// direct) instead of directly. Never set from JSON.
    pub default_outbound: bool,
    /// Internal (DisableEmptyDirectCheck): legacy
    /// download_detour clients may detour to an empty direct
    /// outbound; explicit http_client detours may not
    /// (common/dialer/detour.go). Never set from JSON.
    pub disable_empty_direct_check: bool,
}

impl HttpClient {
    /// option/http.go HTTPClientOptions.IsEmpty: an empty
    /// inline client means "no explicit client" (the default
    /// transport applies where the caller uses one). The
    /// internal flags do not count, mirroring upstream.
    pub fn is_empty(&self) -> bool {
        self.tag.is_empty()
            && self.engine.is_none()
            && self.version == 0
            && !self.disable_version_fallback
            && self.headers.is_empty()
            && self
                .connection_rotation_interval
                .as_deref()
                .is_none_or(|v| parse_duration(v).is_none_or(|d| d.is_zero()))
            && self.quic.idle_timeout.is_none()
            && self.quic.keep_alive_period.is_none()
            && self.quic.stream_receive_window.is_none()
            && self.quic.connection_receive_window.is_none()
            && self.quic.max_concurrent_streams == 0
            && self.quic.initial_packet_size == 0
            && !self.quic.disable_path_mtu_discovery
            && self.tls.is_none()
            && self.detour.is_none()
            && self.domain_resolver.as_ref().is_none_or(|r| {
                r.server.is_none()
                    && r.strategy.is_none()
                    && !r.disable_cache
                    && r.rewrite_ttl.is_none()
                    && r.timeout.is_none()
                    && !r.disable_optimistic_cache
                    && r.client_subnet.is_none()
            })
            && self.dialer.is_empty()
    }
}

/// `option/http.go` HTTPClientOptions reference: a string is a
/// tag into top-level `http_clients`, an object is an inline
/// client definition (its `tag` field is discarded upstream).
#[derive(Debug, Clone)]
pub enum HttpClientRef {
    Tag(String),
    Inline(Box<HttpClient>),
}

impl HttpClientRef {
    /// A tag reference is never empty (IsEmpty checks Tag
    /// first); an inline client is empty when all fields are.
    pub fn is_empty(&self) -> bool {
        match self {
            HttpClientRef::Tag(_) => false,
            HttpClientRef::Inline(client) => client.is_empty(),
        }
    }
}

fn parse_http_client_object(
    obj: &Map<String, Value>,
    what: &str,
    require_tag: bool,
) -> Result<HttpClient, ConfigError> {
    let mut allowed: Vec<&str> = vec![
        "tag",
        "engine",
        "version",
        "disable_version_fallback",
        "headers",
        "connection_rotation_interval",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
        "tls",
    ];
    allowed.extend_from_slice(DIALER_KEYS);
    check_keys(obj, &allowed, what)?;
    let tag = get_str(obj, "tag").unwrap_or_default();
    if require_tag && tag.is_empty() {
        // option/options.go checkHTTPClients.
        return Err(invalid("missing http client tag"));
    }
    // common/httpclient NewTransport rejects an unknown
    // engine at construction (ResolveTransport / manager
    // Start for the default), not at decode: keep the raw
    // value so an unreferenced client stays inert (H5 lazy).
    let engine = get_str(obj, "engine").filter(|s| !s.is_empty());
    let version = get_i64_opt(obj, "version", what)?.unwrap_or(0);
    if !(0..=3).contains(&version) {
        // option/http.go unmarshalHTTPVersionOptions.
        return Err(invalid(format!("unknown HTTP version: {version}")));
    }
    // option/http.go unmarshalHTTPVersionOptions: version 1
    // takes no HTTP2/QUIC tuning fields, version 0/2 no
    // QUIC-only fields; setting one is an unknown-field error
    // upstream (presence counts, even at the zero value).
    let tuning: &[&str] = match version {
        1 => &[
            "idle_timeout",
            "keep_alive_period",
            "stream_receive_window",
            "connection_receive_window",
            "max_concurrent_streams",
            "initial_packet_size",
            "disable_path_mtu_discovery",
        ],
        0 | 2 => &["initial_packet_size", "disable_path_mtu_discovery"],
        _ => &[],
    };
    for field in tuning {
        if obj.get(*field).is_some_and(|v| !v.is_null()) {
            return Err(invalid(format!("{what}: unknown field \"{field}\"")));
        }
    }
    let connection_rotation_interval =
        crate::parse_duration_field(obj, "connection_rotation_interval", what)?;
    if version == 1
        && connection_rotation_interval
            .as_deref()
            .and_then(parse_duration)
            .is_some_and(|d| !d.is_zero())
    {
        // option/http.go unmarshalVersionOptions.
        return Err(invalid(
            "connection_rotation_interval requires HTTP/2 or HTTP/3",
        ));
    }
    Ok(HttpClient {
        tag: if require_tag { tag } else { String::new() },
        engine,
        version,
        disable_version_fallback: get_bool(obj, "disable_version_fallback"),
        headers: parse_headers(obj, what)?,
        connection_rotation_interval,
        quic: parse_quic(obj, what)?,
        tls: parse_tls(obj, what)?,
        detour: get_str(obj, "detour").filter(|s| !s.is_empty()),
        domain_resolver: opt_resolver(obj)?,
        dialer: parse_dialer_options(obj, what)?,
        default_outbound: false,
        disable_empty_direct_check: false,
    })
}

pub(crate) fn parse_http_client(v: &Value) -> Result<HttpClient, ConfigError> {
    let obj = obj_of(v, "http_clients[]")?;
    parse_http_client_object(obj, "http_clients[]", true)
}

/// Parse an `http_client` field (provider/rule-set/dashboard):
/// string tag or inline object. Empty string / empty object is
/// the empty client upstream (`HTTPClientOptions.IsEmpty`), i.e.
/// no explicit client — the route default applies.
pub(crate) fn parse_http_client_ref(
    v: &Value,
    what: &str,
) -> Result<Option<HttpClientRef>, ConfigError> {
    match v {
        // 126: `http_client: null` is the unset value.
        Value::Null => Ok(None),
        Value::String(tag) if tag.is_empty() => Ok(None),
        Value::String(tag) => Ok(Some(HttpClientRef::Tag(tag.clone()))),
        Value::Object(obj) if obj.is_empty() => Ok(None),
        Value::Object(obj) => Ok(Some(HttpClientRef::Inline(Box::new(
            parse_http_client_object(obj, what, false)?,
        )))),
        _ => Err(invalid(format!(
            "{what}: http_client must be a string tag or an object"
        ))),
    }
}

/// One `network_namespaces[]` entry (`option/netns.go`).
#[derive(Debug, Clone)]
pub struct NetworkNamespace {
    /// "default" (empty in JSON) or "unshare".
    pub ns_type: String,
    pub tag: String,
    /// default: system namespace name or absolute path.
    pub path: Option<String>,
    /// unshare: optional file the holder pid is written to.
    pub pid_file: Option<String>,
}

pub(crate) fn parse_network_namespace(v: &Value) -> Result<NetworkNamespace, ConfigError> {
    let obj = obj_of(v, "network_namespaces[]")?;
    let ns_type = get_str(obj, "type").unwrap_or_default();
    let (ns_type, deep): (&str, &[&str]) = match ns_type.as_str() {
        "" | "default" => ("default", &["path"]),
        "unshare" => ("unshare", &["pid_file"]),
        other => return Err(invalid(format!("unknown network namespace type: {other}"))),
    };
    let mut allowed: Vec<&str> = vec!["type", "tag"];
    allowed.extend_from_slice(deep);
    check_keys(obj, &allowed, "network_namespaces[]")?;
    // Tag/path presence is NOT a decode error upstream: it is
    // validated by the manager constructor at box.New
    // (common/netns NewManager), see validate_network_namespaces.
    Ok(NetworkNamespace {
        ns_type: ns_type.to_string(),
        tag: get_str(obj, "tag").unwrap_or_default(),
        path: get_str(obj, "path").filter(|v| !v.is_empty()),
        pid_file: get_str(obj, "pid_file").filter(|v| !v.is_empty()),
    })
}

/// `common/netns` NewManager construction validation (box.New,
/// before Start): on non-Linux any declared namespace fails
/// immediately (manager_stub.go; Android included — the Linux
/// manager is GOOS=linux only); on Linux, in declaration order,
/// missing tag, duplicated tag, and a default namespace
/// without path fail with the upstream texts.
pub fn validate_network_namespaces(namespaces: &[NetworkNamespace]) -> Result<(), String> {
    validate_network_namespaces_on(namespaces, cfg!(target_os = "linux"))
}

pub(crate) fn validate_network_namespaces_on(
    namespaces: &[NetworkNamespace],
    linux: bool,
) -> Result<(), String> {
    if !linux {
        if namespaces.is_empty() {
            return Ok(());
        }
        return Err("network namespaces are only supported on Linux".to_string());
    }
    let mut seen: Vec<&str> = Vec::new();
    for namespace in namespaces {
        if namespace.tag.is_empty() {
            return Err("network namespace: missing tag".to_string());
        }
        if seen.contains(&namespace.tag.as_str()) {
            return Err(format!(
                "network namespace: duplicated tag: {}",
                namespace.tag
            ));
        }
        seen.push(&namespace.tag);
        if namespace.ns_type == "default" && namespace.path.is_none() {
            return Err(format!(
                "network namespace[{}]: missing path",
                namespace.tag
            ));
        }
    }
    Ok(())
}

/// ListenOptions fields (`option/inbound.go`).
const LISTEN_KEYS: &[&str] = &[
    "listen",
    "listen_port",
    "bind_interface",
    "routing_mark",
    "reuse_addr",
    "netns",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "udp_timeout",
    "detour",
    "proxy_protocol",
    "proxy_protocol_accept_no_header",
];

/// One `services[]` entry with typed fields per type. Runtimes
/// live in engine::service_runtime; fields whose runtime subset
/// cannot honor them fail startup listing all of them.
/// option/tailscale.go DERPVerifyClientURLOptions: url +
/// embedded HTTPClientOptions (http_client field).
/// option/tailscale.go DERPMeshOptions: server options + host
/// + tls + dialer options.
#[derive(Debug, Clone, Default)]
pub struct DerpMeshWith {
    pub server: String,
    pub server_port: u16,
    pub host: String,
    pub tls: Option<TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: platform::DialerOptions,
}

#[derive(Debug, Clone)]
pub struct DerpVerifyClientUrl {
    pub url: String,
    pub http_client: Option<HttpClientRef>,
}

#[derive(Debug, Clone, Default)]
pub struct Service {
    pub service_type: String,
    pub tag: String,
    pub listen: Option<ListenOptions>,
    pub tls: Option<InboundTlsOptions>,
    /// api secret / derp home etc. per type below.
    pub secret: Option<String>,
    pub access_control_allow_origin: Vec<String>,
    pub access_control_allow_private_network: bool,
    /// api dashboard (enabled, path); download_url/http_client/
    /// update_interval are recorded as unimplemented flags.
    pub dashboard_enabled: bool,
    pub dashboard_path: Option<String>,
    pub dashboard_download_url: Option<String>,
    pub dashboard_http_client: Option<HttpClientRef>,
    pub dashboard_update_interval: Option<String>,
    /// ssm-api: (route prefix, inbound tag) in config order
    /// (`option/ssmapi.go` Servers TypedMap).
    pub ssm_servers: Vec<(String, String)>,
    pub cache_path: Option<String>,
    /// derp (`option/tailscale.go` DERPServiceOptions).
    pub config_path: Option<String>,
    pub verify_client_endpoint: Vec<String>,
    pub verify_client_url: Vec<DerpVerifyClientUrl>,
    pub verify_client_inbound: Vec<String>,
    pub verify_client_key: Vec<String>,
    pub home: Option<String>,
    pub mesh_with: Vec<DerpMeshWith>,
    pub mesh_psk: Option<String>,
    pub mesh_psk_file: Option<String>,
    pub stun_listen: Option<ListenOptions>,
    pub stun_enabled: bool,
    /// hysteria-realm users (name, token, max_realms).
    pub realm_users: Vec<(String, String, i64)>,
    /// oom-killer (`option/oom_killer.go`).
    pub memory_limit: Option<u64>,
    pub safety_margin: Option<u64>,
    pub min_interval: Option<String>,
    pub max_interval: Option<String>,
    /// usbip (`option/usbip.go`).
    pub usbip_provider: String,
    pub usbip_devices: Vec<UsbipDeviceMatch>,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub detour: Option<String>,
    /// usbip-client dialer domain_resolver/domain_strategy.
    pub domain_resolver: Option<DomainResolver>,
    /// usbip-client full DialerOptions (`option/usbip.go`
    /// USBIPClientServiceOptions embeds DialerOptions); applied
    /// to the server dial like `service/usbip/client.go`.
    pub dialer: platform::DialerOptions,
    /// ccm/ocm (SBR `option/ccm.go`, `option/ocm.go`).
    pub credential_path: Option<String>,
    pub users: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub usages_path: Option<String>,
}

/// `option/usbip.go` USBIPDeviceMatch.
#[derive(Debug, Clone, Default)]
pub struct UsbipDeviceMatch {
    pub bus_id: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial: String,
}

fn parse_usbip_devices(obj: &Map<String, Value>) -> Result<Vec<UsbipDeviceMatch>, ConfigError> {
    let mut out = Vec::new();
    if let Some(devices) = obj.get("devices").filter(|v| !v.is_null()) {
        let devices = devices
            .as_array()
            .ok_or_else(|| invalid("usbip devices must be an array"))?;
        for device in devices {
            let device = obj_of(device, "usbip device")?;
            check_keys(
                device,
                &["bus_id", "vendor_id", "product_id", "serial"],
                "usbip device",
            )?;
            out.push(UsbipDeviceMatch {
                bus_id: get_str(device, "bus_id").unwrap_or_default(),
                vendor_id: get_u16(device, "vendor_id").unwrap_or(0),
                product_id: get_u16(device, "product_id").unwrap_or(0),
                serial: get_str(device, "serial").unwrap_or_default(),
            });
        }
    }
    Ok(out)
}

pub(crate) fn parse_service(v: &Value, index: usize) -> Result<Service, ConfigError> {
    let obj = obj_of(v, "services[]")?;
    let service_type = get_str(obj, "type").unwrap_or_default();
    // Build-tag stub (include/*_stub.go), as endpoints.
    if let Some(stub) = crate::service_stub_error(&service_type) {
        return Err(invalid(stub));
    }
    // (deep fields, has listen options, has tls container, has dialer)
    let (deep, listen, tls, dialer): (&[&str], bool, bool, bool) = match service_type.as_str() {
        // option/api.go APIServiceOptions
        "api" => (
            &[
                "secret",
                "access_control_allow_origin",
                "access_control_allow_private_network",
                "dashboard",
            ],
            true,
            true,
            false,
        ),
        // option/resolved.go ResolvedServiceOptions (listen only,
        // defaults 127.0.0.53:53 upstream)
        "resolved" => (&[], true, false, false),
        // option/ssmapi.go SSMAPIServiceOptions
        "ssm-api" => (&["servers", "cache_path"], true, true, false),
        // option/tailscale.go DERPServiceOptions
        "derp" => (
            &[
                "config_path",
                "verify_client_endpoint",
                "verify_client_url",
                "verify_client_inbound",
                "verify_client_key",
                "home",
                "mesh_with",
                "mesh_psk",
                "mesh_psk_file",
                "stun",
            ],
            true,
            true,
            false,
        ),
        // option/hysteria2.go HysteriaRealmServiceOptions (+ HTTP2Options)
        "hysteria-realm" => (
            &[
                "users",
                "idle_timeout",
                "keep_alive_period",
                "stream_receive_window",
                "connection_receive_window",
                "max_concurrent_streams",
            ],
            true,
            true,
            false,
        ),
        // option/oom_killer.go OOMKillerServiceOptions
        "oom-killer" => (
            &[
                "memory_limit",
                "safety_margin",
                "min_interval",
                "max_interval",
            ],
            false,
            false,
            false,
        ),
        // option/usbip.go USBIPServerServiceOptions
        "usbip-server" => (&["provider", "devices"], true, false, false),
        // option/usbip.go USBIPClientServiceOptions (+ ServerOptions)
        "usbip-client" => (&["server", "server_port", "devices"], false, false, true),
        // SBR option/ccm.go / option/ocm.go
        "ccm" | "ocm" => (
            &[
                "credential_path",
                "users",
                "headers",
                "detour",
                "usages_path",
            ],
            true,
            true,
            false,
        ),
        other => return Err(invalid(format!("unknown service type: {other}"))),
    };
    let mut allowed: Vec<&str> = vec!["type", "tag"];
    allowed.extend_from_slice(deep);
    if listen {
        allowed.extend_from_slice(LISTEN_KEYS);
    }
    if tls {
        allowed.push("tls");
    }
    if dialer {
        allowed.extend_from_slice(DIALER_KEYS);
    }
    check_keys(obj, &allowed, &format!("services[{service_type}]"))?;
    let mut service = Service {
        tag: get_str(obj, "tag").unwrap_or_else(|| index.to_string()),
        service_type: service_type.clone(),
        ..Default::default()
    };
    if listen {
        service.listen = Some(parse_listen(obj, &format!("services[{service_type}]"))?);
    }
    if tls {
        service.tls = parse_inbound_tls(obj, &format!("services[{service_type}]"))?;
    }
    match service_type.as_str() {
        "api" => {
            service.secret = get_str(obj, "secret").filter(|s| !s.is_empty());
            service.access_control_allow_origin = get_str_list(obj, "access_control_allow_origin");
            service.access_control_allow_private_network =
                get_bool(obj, "access_control_allow_private_network");
            // option/api.go APIDashboardOptions: bool | path string
            // | object forms.
            match obj.get("dashboard") {
                None | Some(Value::Null) => {}
                Some(Value::Bool(enabled)) => service.dashboard_enabled = *enabled,
                Some(Value::String(path)) => {
                    service.dashboard_enabled = true;
                    service.dashboard_path = Some(path.clone());
                }
                Some(Value::Object(dashboard)) => {
                    check_keys(
                        dashboard,
                        &[
                            "enabled",
                            "path",
                            "download_url",
                            "http_client",
                            "update_interval",
                        ],
                        "services[api].dashboard",
                    )?;
                    service.dashboard_enabled = get_bool(dashboard, "enabled");
                    service.dashboard_path = get_str(dashboard, "path").filter(|s| !s.is_empty());
                    service.dashboard_download_url =
                        get_str(dashboard, "download_url").filter(|s| !s.is_empty());
                    service.dashboard_http_client = match dashboard.get("http_client") {
                        Some(v) => parse_http_client_ref(v, "services[api].dashboard http_client")?,
                        None => None,
                    };
                    service.dashboard_update_interval =
                        get_str(dashboard, "update_interval").filter(|s| !s.is_empty());
                }
                Some(_) => return Err(invalid("services[api].dashboard: invalid form")),
            }
        }
        "resolved" => {
            // option/resolved.go defaults 127.0.0.53:53.
            let listen = service.listen.get_or_insert_with(Default::default);
            if listen.listen.is_none() {
                listen.listen = Some("127.0.0.53".into());
            }
            if listen.listen_port == 0 && !obj.contains_key("listen_port") {
                listen.listen_port = 53;
            }
        }
        "ssm-api" => {
            let Some(servers) = obj.get("servers").and_then(Value::as_object) else {
                // service/ssmapi/server.go NewService error text.
                return Err(invalid("missing servers"));
            };
            if servers.is_empty() {
                return Err(invalid("missing servers"));
            }
            for (prefix, inbound) in servers {
                let inbound = inbound
                    .as_str()
                    .ok_or_else(|| invalid("services[ssm-api]: servers values must be strings"))?;
                service
                    .ssm_servers
                    .push((prefix.clone(), inbound.to_string()));
            }
            service.cache_path = get_str(obj, "cache_path").filter(|s| !s.is_empty());
        }
        "derp" => {
            service.config_path = get_str(obj, "config_path").filter(|s| !s.is_empty());
            service.verify_client_endpoint = get_str_list(obj, "verify_client_endpoint");
            service.verify_client_inbound = get_str_list(obj, "verify_client_inbound");
            service.verify_client_key = get_str_list(obj, "verify_client_key");
            // verify_client_url entries: string URL or object
            // {url, http_client} (option/tailscale.go
            // DERPVerifyClientURLOptions).
            for entry in match obj.get("verify_client_url") {
                Some(Value::Array(a)) => a.clone(),
                Some(v) if !v.is_null() => vec![v.clone()],
                _ => Vec::new(),
            } {
                match &entry {
                    Value::String(url) => service.verify_client_url.push(DerpVerifyClientUrl {
                        url: url.clone(),
                        http_client: None,
                    }),
                    Value::Object(o) => {
                        check_keys(
                            o,
                            &["url", "http_client"],
                            "services[derp].verify_client_url",
                        )?;
                        let http_client = match o.get("http_client") {
                            Some(v) => parse_http_client_ref(
                                v,
                                "services[derp].verify_client_url http_client",
                            )?,
                            None => None,
                        };
                        service.verify_client_url.push(DerpVerifyClientUrl {
                            url: get_str(o, "url").unwrap_or_default(),
                            http_client,
                        });
                    }
                    _ => return Err(invalid("services[derp]: invalid verify_client_url")),
                }
            }
            service.home = get_str(obj, "home").filter(|s| !s.is_empty());
            for entry in match obj.get("mesh_with") {
                Some(Value::Array(a)) => a.clone(),
                Some(v) if !v.is_null() => vec![v.clone()],
                _ => Vec::new(),
            } {
                let entry = obj_of(&entry, "services[derp].mesh_with")?;
                let mut allowed: Vec<&str> = vec!["server", "server_port", "host", "tls"];
                allowed.extend_from_slice(DIALER_KEYS);
                check_keys(entry, &allowed, "services[derp].mesh_with")?;
                let dialer = parse_dialer_options(entry, "services[derp].mesh_with")?;
                service.mesh_with.push(DerpMeshWith {
                    server: get_str(entry, "server").unwrap_or_default(),
                    server_port: get_u16(entry, "server_port").unwrap_or(0),
                    host: get_str(entry, "host").unwrap_or_default(),
                    tls: parse_tls(entry, "services[derp].mesh_with")?,
                    detour: get_str(entry, "detour").filter(|d| !d.is_empty()),
                    domain_resolver: opt_resolver(entry)?,
                    dialer,
                });
            }
            service.mesh_psk = get_str(obj, "mesh_psk").filter(|s| !s.is_empty());
            service.mesh_psk_file = get_str(obj, "mesh_psk_file").filter(|s| !s.is_empty());
            if let Some(stun) = obj.get("stun").filter(|v| !v.is_null()) {
                let stun = obj_of(stun, "services[derp].stun")?;
                let mut keys: Vec<&str> = vec!["enabled"];
                keys.extend_from_slice(LISTEN_KEYS);
                check_keys(stun, &keys, "services[derp].stun")?;
                service.stun_enabled = get_bool(stun, "enabled");
                let mut stun_listen = parse_listen(stun, "services[derp].stun")?;
                // service/derp/service.go STUN defaults ::/3478.
                if stun_listen.listen.is_none() {
                    stun_listen.listen = Some("::".into());
                }
                if stun_listen.listen_port == 0 && !stun.contains_key("listen_port") {
                    stun_listen.listen_port = 3478;
                }
                service.stun_listen = Some(stun_listen);
            }
        }
        "hysteria-realm" => {
            let Some(users) = obj.get("users").and_then(Value::as_array) else {
                // protocol/hysteria2/realm.go NewRealmService text.
                return Err(invalid("missing users"));
            };
            if users.is_empty() {
                return Err(invalid("missing users"));
            }
            for (i, user) in users.iter().enumerate() {
                let user = obj_of(user, "services[hysteria-realm] user")?;
                check_keys(user, &["name", "token", "max_realms"], "realm user")?;
                let name = get_str(user, "name").unwrap_or_default();
                let token = get_str(user, "token").unwrap_or_default();
                if name.is_empty() {
                    return Err(invalid(format!("missing name for user[{i}]")));
                }
                if token.is_empty() {
                    return Err(invalid(format!("missing token for user[{i}]")));
                }
                service.realm_users.push((
                    name,
                    token,
                    get_i64_opt(user, "max_realms", "services[hysteria-realm] user")?.unwrap_or(0),
                ));
            }
        }
        "oom-killer" => {
            for (field, slot) in [
                ("memory_limit", &mut service.memory_limit),
                ("safety_margin", &mut service.safety_margin),
            ] {
                if let Some(v) = obj.get(field) {
                    *slot = Some(
                        parse_memory_bytes(v)
                            .ok_or_else(|| invalid(format!("oom-killer: invalid {field}")))?,
                    );
                }
            }
            service.min_interval = get_str(obj, "min_interval");
            service.max_interval = get_str(obj, "max_interval");
            for interval in [&service.min_interval, &service.max_interval]
                .into_iter()
                .flatten()
            {
                if parse_duration(interval).is_none() {
                    return Err(invalid(format!("oom-killer: invalid interval: {interval}")));
                }
            }
        }
        "usbip-server" => {
            let provider = get_str(obj, "provider").unwrap_or_default();
            if !["", "default", "dynamic"].contains(&provider.as_str()) {
                // option/usbip.go UnmarshalJSON error text.
                return Err(invalid(format!("unknown usbip provider type: {provider}")));
            }
            service.usbip_provider = if provider.is_empty() {
                "default".into()
            } else {
                provider
            };
            service.usbip_devices = parse_usbip_devices(obj)?;
            if service.usbip_provider == "dynamic" && !service.usbip_devices.is_empty() {
                // option/usbip.go USBIPDynamicProviderOptions is
                // empty; devices belong to the default provider.
                return Err(invalid(
                    "services[usbip-server]: devices is only supported with the default provider",
                ));
            }
            // service/usbip/server.go default port 3240.
            let listen = service.listen.get_or_insert_with(Default::default);
            if listen.listen_port == 0 && !obj.contains_key("listen_port") {
                listen.listen_port = 3240;
            }
        }
        "usbip-client" => {
            service.server = get_str(obj, "server").filter(|s| !s.is_empty());
            service.server_port = get_u16(obj, "server_port");
            service.usbip_devices = parse_usbip_devices(obj)?;
            service.detour = get_str(obj, "detour").filter(|s| !s.is_empty());
            service.domain_resolver = opt_resolver(obj)?;
            service.dialer = parse_dialer_options(obj, "services[usbip-client]")?;
        }
        "ccm" | "ocm" => {
            service.credential_path = get_str(obj, "credential_path").filter(|s| !s.is_empty());
            if let Some(users) = obj.get("users") {
                let users = users
                    .as_array()
                    .ok_or_else(|| invalid("services users must be an array"))?;
                for user in users {
                    let user = obj_of(user, "service user")?;
                    check_keys(user, &["name", "token"], "service user")?;
                    service.users.push((
                        get_str(user, "name").unwrap_or_default(),
                        get_str(user, "token").unwrap_or_default(),
                    ));
                }
            }
            service.headers = parse_headers(obj, &format!("services[{service_type}]"))?;
            service.detour = get_str(obj, "detour").filter(|s| !s.is_empty());
            service.usages_path = get_str(obj, "usages_path").filter(|s| !s.is_empty());
        }
        _ => {}
    }
    Ok(service)
}

/// `option/experimental.go` CacheFileOptions.
#[derive(Debug, Clone, Default)]
pub struct CacheFileOptions {
    pub enabled: bool,
    pub path: Option<String>,
    pub cache_id: Option<String>,
    pub store_fakeip: bool,
    pub store_dns: bool,
    pub buffer_size: Option<u64>,
    pub flush_interval: Option<String>,
    /// Deprecated upstream, replaced by store_dns.
    pub store_rdrc: bool,
    pub rdrc_timeout: Option<String>,
}

/// `option/experimental.go` ClashAPIOptions (+ SBR external-ui
/// http client / update interval).
#[derive(Debug, Clone, Default)]
pub struct ClashApiOptions {
    pub external_controller: Option<String>,
    pub external_ui: Option<String>,
    pub external_ui_download_url: Option<String>,
    pub external_ui_download_detour: Option<String>,
    pub external_ui_http_client: Option<HttpClientRef>,
    pub external_ui_update_interval: Option<String>,
    /// Kernel extension (not upstream/reF1nd): bound for one
    /// external_ui download. Absent or "0" = no cap (upstream
    /// synchronous download); set it to keep a stalled
    /// dashboard download from holding startup (prism.13).
    pub external_ui_download_timeout: Option<String>,
    pub secret: Option<String>,
    pub default_mode: Option<String>,
    pub access_control_allow_origin: Vec<String>,
    pub access_control_allow_private_network: bool,
    /// Deprecated pre-1.8 fields; upstream rejects them at server
    /// construction (`experimental/clashapi/server.go` NewServer).
    pub deprecated_cache_fields: bool,
}

impl ClashApiOptions {
    /// Parsed `external_ui_download_timeout`; None = unbounded.
    pub fn external_ui_download_timeout(&self) -> Option<std::time::Duration> {
        self.external_ui_download_timeout
            .as_deref()
            .and_then(parse_duration)
            .filter(|d| !d.is_zero())
    }
}

/// `option/experimental.go` V2RayAPIOptions.
#[derive(Debug, Clone, Default)]
pub struct V2RayApiOptions {
    pub listen: Option<String>,
    pub stats_enabled: bool,
    pub stats_inbounds: Vec<String>,
    pub stats_outbounds: Vec<String>,
    pub stats_users: Vec<String>,
}

/// SBR `option/experimental.go` ObservabilityOptions.
#[derive(Debug, Clone, Default)]
pub struct ObservabilityOptions {
    pub enabled: bool,
    pub recent_connections: i64,
    pub recent_ttl: Option<String>,
    pub top_k_size: i64,
    pub expose_sensitive: bool,
}

/// `option/debug.go` DebugOptions. The Go runtime knobs
/// (gc_percent/max_stack/max_threads/panic_on_fault/trace_back/
/// memory_limit) have no Rust runtime equivalent: they are
/// modeled and accepted, applied as far as this kernel can
/// (see engine services debug handling), never silently
/// dropped at parse time. `oom_killer` presence is rejected
/// at startup with the upstream text (debug.go
/// checkDebugOptions).
#[derive(Debug, Clone, Default)]
pub struct DebugOptions {
    pub listen: Option<String>,
    pub gc_percent: Option<i64>,
    pub max_stack: Option<i64>,
    pub max_threads: Option<i64>,
    pub panic_on_fault: Option<bool>,
    pub trace_back: Option<String>,
    pub memory_limit: Option<u64>,
    pub oom_killer: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct ExperimentalOptions {
    pub cache_file: Option<CacheFileOptions>,
    pub clash_api: Option<ClashApiOptions>,
    pub v2ray_api: Option<V2RayApiOptions>,
    pub debug: Option<DebugOptions>,
    pub observability: Option<ObservabilityOptions>,
    pub urltest_unified_delay: bool,
}

fn parse_cache_file(v: &Value) -> Result<CacheFileOptions, ConfigError> {
    let obj = obj_of(v, "experimental.cache_file")?;
    check_keys(
        obj,
        &[
            "enabled",
            "path",
            "cache_id",
            "store_fakeip",
            "store_dns",
            "buffer_size",
            "flush_interval",
            "store_rdrc",
            "rdrc_timeout",
        ],
        "experimental.cache_file",
    )?;
    let buffer_size = match obj.get("buffer_size") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            parse_memory_bytes(v)
                .ok_or_else(|| invalid("experimental.cache_file: invalid buffer_size"))?,
        ),
    };
    for field in ["flush_interval", "rdrc_timeout"] {
        if let Some(s) = get_str(obj, field) {
            if parse_duration(&s).is_none() {
                return Err(invalid(format!(
                    "experimental.cache_file: invalid {field}: {s}"
                )));
            }
        }
    }
    Ok(CacheFileOptions {
        enabled: get_bool(obj, "enabled"),
        path: get_str(obj, "path").filter(|s| !s.is_empty()),
        cache_id: get_str(obj, "cache_id").filter(|s| !s.is_empty()),
        store_fakeip: get_bool(obj, "store_fakeip"),
        store_dns: get_bool(obj, "store_dns"),
        buffer_size,
        flush_interval: get_str(obj, "flush_interval"),
        store_rdrc: get_bool(obj, "store_rdrc"),
        rdrc_timeout: get_str(obj, "rdrc_timeout"),
    })
}

fn parse_clash_api(v: &Value) -> Result<ClashApiOptions, ConfigError> {
    let obj = obj_of(v, "experimental.clash_api")?;
    check_keys(
        obj,
        &[
            "external_controller",
            "external_ui",
            "external_ui_download_url",
            "external_ui_download_detour",
            "external_ui_http_client",
            "external_ui_update_interval",
            "external_ui_download_timeout",
            "secret",
            "default_mode",
            "access_control_allow_origin",
            "access_control_allow_private_network",
            "cache_file",
            "cache_id",
            "store_mode",
            "store_selected",
            "store_fakeip",
        ],
        "experimental.clash_api",
    )?;
    if let Some(timeout) = get_str(obj, "external_ui_download_timeout") {
        if parse_duration(&timeout).is_none() {
            return Err(invalid(format!(
                "experimental.clash_api: invalid external_ui_download_timeout: {timeout}"
            )));
        }
    }
    Ok(ClashApiOptions {
        external_controller: get_str(obj, "external_controller").filter(|s| !s.is_empty()),
        external_ui: get_str(obj, "external_ui").filter(|s| !s.is_empty()),
        external_ui_download_url: get_str(obj, "external_ui_download_url")
            .filter(|s| !s.is_empty()),
        external_ui_download_detour: get_str(obj, "external_ui_download_detour")
            .filter(|s| !s.is_empty()),
        external_ui_http_client: match obj.get("external_ui_http_client") {
            Some(v) => parse_http_client_ref(v, "experimental.clash_api.external_ui_http_client")?,
            None => None,
        },
        external_ui_update_interval: get_str(obj, "external_ui_update_interval"),
        external_ui_download_timeout: get_str(obj, "external_ui_download_timeout"),
        secret: get_str(obj, "secret").filter(|s| !s.is_empty()),
        default_mode: get_str(obj, "default_mode").filter(|s| !s.is_empty()),
        access_control_allow_origin: get_str_list(obj, "access_control_allow_origin"),
        access_control_allow_private_network: get_bool(obj, "access_control_allow_private_network"),
        deprecated_cache_fields: get_bool(obj, "store_mode")
            || get_bool(obj, "store_selected")
            || get_bool(obj, "store_fakeip")
            || get_str(obj, "cache_file").is_some_and(|s| !s.is_empty())
            || get_str(obj, "cache_id").is_some_and(|s| !s.is_empty()),
    })
}

/// A removed-extension value that could never have taken
/// effect: null, empty object/array, or an object whose only
/// content is `enabled: false` plus empty collections/strings.
fn removed_field_is_inert(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(obj) => obj.iter().all(|(key, value)| match value {
            Value::Null => true,
            Value::Bool(false) => key == "enabled",
            Value::Array(items) => items.is_empty(),
            Value::Object(inner) => inner.is_empty(),
            Value::String(s) => s.is_empty(),
            _ => false,
        }),
        _ => false,
    }
}

pub(crate) fn parse_experimental(v: &Value) -> Result<ExperimentalOptions, ConfigError> {
    let obj = obj_of(v, "experimental")?;
    check_keys(
        obj,
        &[
            "cache_file",
            "clash_api",
            "v2ray_api",
            "debug",
            "http_rewrite",
            "mitm",
            "scripts",
            "modules",
            "observability",
            "urltest_unified_delay",
        ],
        "experimental",
    )?;
    let mut out = ExperimentalOptions {
        urltest_unified_delay: get_bool(obj, "urltest_unified_delay"),
        ..Default::default()
    };
    if let Some(v) = obj.get("cache_file").filter(|v| !v.is_null()) {
        out.cache_file = Some(parse_cache_file(v)?);
    }
    if let Some(v) = obj.get("clash_api").filter(|v| !v.is_null()) {
        out.clash_api = Some(parse_clash_api(v)?);
    }
    if let Some(v) = obj.get("v2ray_api").filter(|v| !v.is_null()) {
        let v2ray = obj_of(v, "experimental.v2ray_api")?;
        check_keys(v2ray, &["listen", "stats"], "experimental.v2ray_api")?;
        let mut stats_enabled = false;
        let mut stats_inbounds = Vec::new();
        let mut stats_outbounds = Vec::new();
        let mut stats_users = Vec::new();
        if let Some(stats) = v2ray.get("stats").filter(|v| !v.is_null()) {
            let stats = obj_of(stats, "experimental.v2ray_api.stats")?;
            check_keys(
                stats,
                &["enabled", "inbounds", "outbounds", "users"],
                "experimental.v2ray_api.stats",
            )?;
            stats_enabled = get_bool(stats, "enabled");
            stats_inbounds = get_str_list(stats, "inbounds");
            stats_outbounds = get_str_list(stats, "outbounds");
            stats_users = get_str_list(stats, "users");
        }
        out.v2ray_api = Some(V2RayApiOptions {
            listen: get_str(v2ray, "listen").filter(|s| !s.is_empty()),
            stats_enabled,
            stats_inbounds,
            stats_outbounds,
            stats_users,
        });
    }
    if let Some(v) = obj.get("debug").filter(|v| !v.is_null()) {
        let debug = obj_of(v, "experimental.debug")?;
        check_keys(
            debug,
            &[
                "listen",
                "gc_percent",
                "max_stack",
                "max_threads",
                "panic_on_fault",
                "trace_back",
                "memory_limit",
                "oom_killer",
            ],
            "experimental.debug",
        )?;
        let memory_limit = match debug.get("memory_limit") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                parse_memory_bytes(v)
                    .ok_or_else(|| invalid("experimental.debug: invalid memory_limit"))?,
            ),
        };
        out.debug =
            Some(DebugOptions {
                listen: get_str(debug, "listen").filter(|s| !s.is_empty()),
                gc_percent: get_i64_opt(debug, "gc_percent", "experimental.debug")?,
                max_stack: get_i64_opt(debug, "max_stack", "experimental.debug")?,
                max_threads: get_i64_opt(debug, "max_threads", "experimental.debug")?,
                panic_on_fault: get_bool_opt(debug, "panic_on_fault", "experimental.debug")?,
                trace_back: get_str(debug, "trace_back").filter(|s| !s.is_empty()),
                memory_limit,
                oom_killer: match debug.get("oom_killer") {
                    None | Some(Value::Null) => None,
                    // option/debug.go: *bool; a non-bool is a parse
                    // error upstream, never silently dropped (the
                    // presence check in checkDebugOptions must see it).
                    Some(v) => Some(v.as_bool().ok_or_else(|| {
                        invalid("experimental.debug: oom_killer must be a boolean")
                    })?),
                },
            });
    }
    if let Some(v) = obj.get("observability").filter(|v| !v.is_null()) {
        let obs = obj_of(v, "experimental.observability")?;
        check_keys(
            obs,
            &[
                "enabled",
                "recent_connections",
                "recent_ttl",
                "top_k_size",
                "expose_sensitive",
            ],
            "experimental.observability",
        )?;
        if let Some(ttl) = get_str(obs, "recent_ttl") {
            if parse_duration(&ttl).is_none() {
                return Err(invalid(format!(
                    "experimental.observability: invalid recent_ttl: {ttl}"
                )));
            }
        }
        out.observability = Some(ObservabilityOptions {
            enabled: get_bool(obs, "enabled"),
            recent_connections: obs
                .get("recent_connections")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            recent_ttl: get_str(obs, "recent_ttl"),
            top_k_size: obs.get("top_k_size").and_then(Value::as_i64).unwrap_or(0),
            expose_sensitive: get_bool(obs, "expose_sensitive"),
        });
    }
    // Removed SBR deep-processing extension (mitm/http_rewrite/
    // scripts/modules): official sing-box experimental has no
    // such fields. Empty/disabled remnants from stored SBR
    // profiles stay accepted so old configs still load; anything
    // that would have taken effect errors explicitly, listing
    // every offending field at once.
    let removed: Vec<&str> = ["mitm", "http_rewrite", "scripts", "modules"]
        .into_iter()
        .filter(|name| obj.get(*name).is_some_and(|v| !removed_field_is_inert(v)))
        .collect();
    if !removed.is_empty() {
        return Err(invalid(format!(
            "experimental.{}: MitM/http_rewrite/scripts/modules were removed from this kernel and are not supported (official sing-box has no such fields); remove them from the configuration",
            removed.join(", experimental.")
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod netns_tests {
    use super::*;

    fn namespace(ns_type: &str, tag: &str, path: Option<&str>) -> NetworkNamespace {
        NetworkNamespace {
            ns_type: ns_type.to_string(),
            tag: tag.to_string(),
            path: path.map(str::to_string),
            pid_file: None,
        }
    }

    #[test]
    fn manager_construction_validation() {
        // common/netns NewManager texts and order.
        assert_eq!(
            validate_network_namespaces_on(&[namespace("default", "", Some("/x"))], true)
                .unwrap_err(),
            "network namespace: missing tag"
        );
        assert_eq!(
            validate_network_namespaces_on(
                &[
                    namespace("unshare", "a", None),
                    namespace("default", "a", Some("/x")),
                ],
                true
            )
            .unwrap_err(),
            "network namespace: duplicated tag: a"
        );
        assert_eq!(
            validate_network_namespaces_on(&[namespace("default", "a", None)], true).unwrap_err(),
            "network namespace[a]: missing path"
        );
        assert!(validate_network_namespaces_on(
            &[
                namespace("default", "a", Some("system-name")),
                namespace("unshare", "b", None),
            ],
            true
        )
        .is_ok());
        // manager_stub.go: any declaration fails off Linux
        // (Android included), empty is fine.
        assert_eq!(
            validate_network_namespaces_on(&[namespace("unshare", "a", None)], false).unwrap_err(),
            "network namespaces are only supported on Linux"
        );
        assert!(validate_network_namespaces_on(&[], false).is_ok());
    }
}
