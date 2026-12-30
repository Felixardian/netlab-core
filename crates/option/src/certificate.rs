use crate::*;
use serde_json::{Map, Value};

/// `option/certificate.go` CertificateOptions (Phase 2b:
/// definition in common, re-exported unchanged).
pub use common::CertificateOptions;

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

pub(crate) fn provider_port(obj: &Map<String, Value>, key: &str) -> Result<u16, ConfigError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(value) => value
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| invalid(format!("certificate_providers[]: invalid {key}"))),
    }
}

pub(crate) fn parse_acme_dns01(
    obj: &Map<String, Value>,
    legacy: bool,
) -> Result<Option<AcmeDns01Options>, ConfigError> {
    let Some(value) = obj.get("dns01_challenge").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let dns = obj_of(value, "certificate_providers[].dns01_challenge")?;
    // Both option/acme.go and option/tls_acme.go require a known
    // provider when the challenge object is present.
    let provider = get_str(dns, "provider").unwrap_or_default();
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

pub(crate) fn parse_acme_provider(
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

pub(crate) fn parse_origin_ca_provider(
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
pub(crate) const ACME_KEYS: &[&str] = &[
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

pub(crate) const ORIGIN_CA_KEYS: &[&str] = &[
    "domain",
    "data_directory",
    "api_token",
    "origin_ca_key",
    "request_type",
    "requested_validity",
    "http_client",
];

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
        tag: tag_of(obj, index),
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
            if obj.contains_key("tag") {
                return Err(invalid("inline certificate provider: unknown field: tag"));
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

pub(crate) const LEGACY_ACME_KEYS: &[&str] = &[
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
    // Unmarshal every supplied field before deciding whether ACME
    // is active. Empty domains do not waive nested decode errors.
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
    Ok((!out.domain.is_empty()).then_some(out))
}

#[cfg(test)]
mod batch115 {
    #[test]
    fn malformed_store_and_root_lists_must_not_fall_back_to_system() {
        for entry in [
            r#"{"store":false}"#,
            r#"{"store":1}"#,
            r#"{"certificate_path":42}"#,
            r#"{"certificate_directory_path":[true]}"#,
            r#"{"certificate":[1]}"#,
        ] {
            assert!(
                crate::parse(&format!(r#"{{"certificate":{entry}}}"#)).is_err(),
                "{entry}"
            );
        }
        for store in ["", "none", "system", "mozilla", "chrome"] {
            let parsed =
                crate::parse(&format!(r#"{{"certificate":{{"store":"{store}"}}}}"#)).unwrap();
            assert_eq!(
                parsed.certificate.store_kind(),
                if store.is_empty() { "system" } else { store }
            );
        }
    }
}
