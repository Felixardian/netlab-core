//! Pure validation and normalization for a Tailscale endpoint configuration.
//!
//! This module only handles caller-provided configuration values. It does not
//! read files, contact a control server, register a device, or expose auth
//! material values in errors.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// User's exit-node selection mode (same shape as experiments/exit-node).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExitMode {
    /// Do not use an exit node.
    Off,
    /// Use the peer with this stable identifier.
    Specific(String),
    /// Select the best currently available exit candidate.
    Auto,
}

/// Raw endpoint configuration before defaults and validation are applied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawEndpointConfig {
    /// Optional state directory.
    pub state_dir: Option<String>,
    /// Optional endpoint hostname.
    pub hostname: Option<String>,
    /// Optional control-server URL.
    pub control_url: Option<String>,
    /// Whether the endpoint is ephemeral.
    pub ephemeral: Option<bool>,
    /// Whether peer routes are accepted.
    pub accept_routes: Option<bool>,
    /// Whether MagicDNS is accepted.
    pub accept_dns: Option<bool>,
    /// Empty, `auto`, or a specific exit peer identifier.
    pub exit_node: Option<String>,
    /// Whether LAN access remains enabled with an exit node.
    pub exit_node_allow_lan_access: Option<bool>,
    /// Raw advertised CIDR strings.
    pub advertise_routes: Vec<String>,
    /// Whether default IPv4 and IPv6 routes should be advertised.
    pub advertise_exit_node: Option<bool>,
    /// Raw advertised tags.
    pub advertise_tags: Vec<String>,
    /// Listening port, with zero meaning a random port.
    pub listen_port: Option<u16>,
    /// Whether registration/auth material is present. Its value is not
    /// inspected by this module.
    pub has_auth_material: bool,
}

/// Endpoint configuration after defaults and normalization are applied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedConfig {
    /// State directory, or an empty string when omitted.
    pub state_dir: String,
    /// Hostname, or an empty string when omitted.
    pub hostname: String,
    /// Trimmed control URL, or `None` for an omitted or empty value.
    pub control_url: Option<String>,
    /// Whether the endpoint is ephemeral.
    pub ephemeral: bool,
    /// Whether peer routes are accepted.
    pub accept_routes: bool,
    /// Whether MagicDNS is accepted.
    pub accept_dns: bool,
    /// Empty string when omitted, otherwise the trimmed selected peer value.
    pub exit_node: String,
    /// Whether LAN access remains enabled with an exit node.
    pub exit_node_allow_lan_access: bool,
    /// Valid, canonical CIDR strings.
    pub advertise_routes: Vec<String>,
    /// Whether default exit-node routes were requested.
    pub advertise_exit_node: bool,
    /// Trimmed, valid advertised tags.
    pub advertise_tags: Vec<String>,
    /// Listening port, with zero meaning a random port.
    pub listen_port: u16,
    /// Presence flag copied without inspecting any credential value.
    pub has_auth_material: bool,
    /// Derived exit-node selection mode.
    pub exit_mode: ExitMode,
}

/// One validation error. Messages never include raw credential values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigError {
    /// Input field associated with the error.
    pub field: String,
    /// Human-readable validation message.
    pub message: String,
}

/// Normalize a raw endpoint configuration or return every validation error.
///
/// Defaults are `false` for `ephemeral`, `accept_routes`,
/// `exit_node_allow_lan_access`, and `advertise_exit_node`; `true` for
/// `accept_dns`; and `0` for `listen_port`. Empty `control_url` becomes
/// `None`. Omitted string fields become empty strings.
pub fn normalize(raw: RawEndpointConfig) -> Result<NormalizedConfig, Vec<ConfigError>> {
    let state_dir = raw.state_dir.unwrap_or_default().trim().to_owned();
    let hostname = raw.hostname.unwrap_or_default().trim().to_owned();
    let exit_node = raw.exit_node.unwrap_or_default().trim().to_owned();
    let ephemeral = raw.ephemeral.unwrap_or(false);
    let accept_routes = raw.accept_routes.unwrap_or(false);
    let accept_dns = raw.accept_dns.unwrap_or(true);
    let exit_node_allow_lan_access = raw.exit_node_allow_lan_access.unwrap_or(false);
    let advertise_exit_node = raw.advertise_exit_node.unwrap_or(false);
    let listen_port = raw.listen_port.unwrap_or(0);

    let mut errors = Vec::new();
    validate_hostname(&hostname, &mut errors);
    let control_url = normalize_control_url(raw.control_url, &mut errors);

    if exit_node_allow_lan_access && exit_node.is_empty() {
        errors.push(ConfigError {
            field: "exit_node_allow_lan_access".to_owned(),
            message: "requires a non-empty exit_node".to_owned(),
        });
    }

    let mut advertise_routes = Vec::new();
    for (index, route) in raw.advertise_routes.iter().enumerate() {
        match normalize_cidr(route) {
            Some(route) => push_unique(&mut advertise_routes, route),
            None => errors.push(ConfigError {
                field: format!("advertise_routes[{index}]"),
                message: "must be a valid IPv4 or IPv6 CIDR".to_owned(),
            }),
        }
    }

    if advertise_exit_node {
        push_unique(&mut advertise_routes, "0.0.0.0/0".to_owned());
        push_unique(&mut advertise_routes, "::/0".to_owned());
    }

    let mut advertise_tags = Vec::new();
    for (index, tag) in raw.advertise_tags.iter().enumerate() {
        let tag = tag.trim();
        if !tag.starts_with("tag:") || tag[4..].trim().is_empty() {
            errors.push(ConfigError {
                field: format!("advertise_tags[{index}]"),
                message: "must start with tag: and have a non-empty suffix".to_owned(),
            });
        } else {
            advertise_tags.push(tag.to_owned());
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let exit_mode = match exit_node.as_str() {
        "" => ExitMode::Off,
        "auto" => ExitMode::Auto,
        selected => ExitMode::Specific(selected.to_owned()),
    };

    Ok(NormalizedConfig {
        state_dir,
        hostname,
        control_url,
        ephemeral,
        accept_routes,
        accept_dns,
        exit_node,
        exit_node_allow_lan_access,
        advertise_routes,
        advertise_exit_node,
        advertise_tags,
        listen_port,
        has_auth_material: raw.has_auth_material,
        exit_mode,
    })
}

fn validate_hostname(hostname: &str, errors: &mut Vec<ConfigError>) {
    if hostname.is_empty() {
        return;
    }

    let valid_chars = hostname
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    if hostname.len() > 63 || !valid_chars || hostname.starts_with('-') || hostname.ends_with('-') {
        errors.push(ConfigError {
            field: "hostname".to_owned(),
            message: "must use letters, digits, and hyphens, be 63 bytes or shorter, and not start or end with a hyphen".to_owned(),
        });
    }
}

/// The raw authority and the parsed control URL must agree on loopback.
pub fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
        || host == "[::1]"
}

fn normalize_control_url(raw: Option<String>, errors: &mut Vec<ConfigError>) -> Option<String> {
    let value = raw.unwrap_or_default();
    let value = value.trim();
    if value.is_empty() {
        return None;
    }

    if let Some(authority) = value.strip_prefix("https://") {
        let host = authority.split('/').next().unwrap_or_default();
        if !host.is_empty() {
            return Some(value.to_owned());
        }
    }

    if let Some(rest) = value.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or_default();
        if !authority.contains('@') && !value.contains(['?', '#', '\\']) {
            let host = match authority.rsplit_once(':') {
                Some((host, port)) if !authority.ends_with(']') && port.parse::<u16>().is_ok() => {
                    host
                }
                _ => authority,
            };
            if is_loopback_host(host) {
                return Some(value.to_owned());
            }
        }
    }
    errors.push(ConfigError {
        field: "control_url".to_owned(),
        message: "must start with https://, with http:// allowed only for loopback".to_owned(),
    });
    None
}

fn normalize_cidr(value: &str) -> Option<String> {
    let value = value.trim();
    let (address, prefix) = value.split_once('/')?;
    if prefix.is_empty() || prefix.contains('/') {
        return None;
    }

    let address = IpAddr::from_str(address).ok()?;
    let prefix_len = prefix.parse::<u8>().ok()?;
    let max_prefix = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_len > max_prefix {
        return None;
    }

    Some(format!(
        "{}/{}",
        masked_address(address, prefix_len),
        prefix_len
    ))
}

fn masked_address(address: IpAddr, prefix_len: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            IpAddr::V4(Ipv4Addr::from(
                mask_bits(u32::from(address) as u128, prefix_len, 32) as u32,
            ))
        }
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from(mask_bits(
            u128::from(address),
            prefix_len,
            128,
        ))),
    }
}

fn mask_bits(value: u128, prefix_len: u8, width: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= width {
        value
    } else {
        value & (u128::MAX << (width - prefix_len))
    }
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !values.iter().any(|existing| existing == &value) {
        values.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_raw() -> RawEndpointConfig {
        RawEndpointConfig {
            state_dir: None,
            hostname: None,
            control_url: None,
            ephemeral: None,
            accept_routes: None,
            accept_dns: None,
            exit_node: None,
            exit_node_allow_lan_access: None,
            advertise_routes: Vec::new(),
            advertise_exit_node: None,
            advertise_tags: Vec::new(),
            listen_port: None,
            has_auth_material: false,
        }
    }

    #[test]
    fn empty_config_expands_all_defaults() {
        let normalized = normalize(empty_raw()).expect("empty config should be valid");

        assert_eq!(normalized.state_dir, "");
        assert_eq!(normalized.hostname, "");
        assert_eq!(normalized.control_url, None);
        assert!(!normalized.ephemeral);
        assert!(!normalized.accept_routes);
        assert!(normalized.accept_dns);
        assert_eq!(normalized.exit_node, "");
        assert!(!normalized.exit_node_allow_lan_access);
        assert!(normalized.advertise_routes.is_empty());
        assert!(!normalized.advertise_exit_node);
        assert!(normalized.advertise_tags.is_empty());
        assert_eq!(normalized.listen_port, 0);
        assert_eq!(normalized.exit_mode, ExitMode::Off);
    }

    #[test]
    fn http_is_loopback_only() {
        for host in ["localhost", "LOCALHOST", "127.0.0.1", "127.0.0.2", "[::1]"] {
            let url = format!("http://{host}:8040/control");
            assert_eq!(
                normalize_control_url(Some(url.clone()), &mut vec![]),
                Some(url)
            );
        }
        for host in [
            "localhost.example",
            "0.0.0.0",
            "192.0.2.1",
            "[::]",
            "example.test@localhost",
            "127.1",
            "127.0.0.1.example",
        ] {
            assert!(normalize_control_url(Some(format!("http://{host}/")), &mut vec![]).is_none());
        }
    }

    #[test]
    fn valid_hostname_and_localhost_http_url_are_normalized() {
        let mut raw = empty_raw();
        raw.hostname = Some("  node-01  ".to_owned());
        raw.control_url = Some("http://localhost:8080/control".to_owned());

        let normalized = normalize(raw).expect("valid hostname and localhost URL");

        assert_eq!(normalized.hostname, "node-01");
        assert_eq!(
            normalized.control_url,
            Some("http://localhost:8080/control".to_owned())
        );
    }

    #[test]
    fn hostname_and_control_url_validation_reject_invalid_values() {
        let mut raw = empty_raw();
        raw.hostname = Some("-bad_name".to_owned());
        raw.control_url = Some("http://control.example".to_owned());

        let errors = normalize(raw).expect_err("invalid hostname and URL should fail");

        assert_eq!(errors.len(), 2);
        assert_eq!(errors[0].field, "hostname");
        assert_eq!(errors[1].field, "control_url");
    }

    #[test]
    fn exit_node_modes_and_lan_combination_are_mapped() {
        let mut raw = empty_raw();
        raw.exit_node = Some("auto".to_owned());
        raw.exit_node_allow_lan_access = Some(true);

        let normalized = normalize(raw).expect("auto mode should be valid");

        assert_eq!(normalized.exit_mode, ExitMode::Auto);
        assert!(normalized.exit_node_allow_lan_access);
    }

    #[test]
    fn lan_access_without_exit_node_is_rejected() {
        let mut raw = empty_raw();
        raw.exit_node_allow_lan_access = Some(true);

        let errors = normalize(raw).expect_err("LAN access without exit should fail");

        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, "exit_node_allow_lan_access");
    }

    #[test]
    fn cidrs_are_validated_canonicalized_and_invalid_items_are_reported() {
        let mut raw = empty_raw();
        raw.advertise_routes = vec![
            "192.0.2.42/24".to_owned(),
            "2001:db8:1::42/48".to_owned(),
            "not-a-cidr".to_owned(),
        ];

        let errors = normalize(raw).expect_err("one invalid CIDR should fail");

        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, "advertise_routes[2]");
    }

    #[test]
    fn valid_cidrs_are_canonicalized_in_a_successful_config() {
        let mut raw = empty_raw();
        raw.advertise_routes = vec!["192.0.2.42/24".to_owned(), "2001:db8:1::42/48".to_owned()];

        let normalized = normalize(raw).expect("valid CIDRs should normalize");

        assert_eq!(
            normalized.advertise_routes,
            vec!["192.0.2.0/24", "2001:db8:1::/48"]
        );
    }

    #[test]
    fn tags_require_tag_prefix_and_non_empty_suffix() {
        let mut raw = empty_raw();
        raw.advertise_tags = vec![
            "tag:server".to_owned(),
            "server".to_owned(),
            "tag: ".to_owned(),
        ];

        let errors = normalize(raw).expect_err("invalid tags should fail");

        assert_eq!(errors.len(), 2);
        assert_eq!(errors[0].field, "advertise_tags[1]");
        assert_eq!(errors[1].field, "advertise_tags[2]");
    }

    #[test]
    fn advertise_exit_node_adds_both_default_routes_and_deduplicates() {
        let mut raw = empty_raw();
        raw.advertise_exit_node = Some(true);
        raw.advertise_routes = vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()];

        let normalized = normalize(raw).expect("advertise exit should add defaults");

        assert_eq!(normalized.advertise_routes, vec!["0.0.0.0/0", "::/0"]);
    }

    #[test]
    fn all_errors_are_collected_without_exposing_auth_material() {
        let mut raw = empty_raw();
        raw.hostname = Some("bad_name".to_owned());
        raw.control_url = Some("http://control.example".to_owned());
        raw.exit_node_allow_lan_access = Some(true);
        raw.advertise_routes = vec!["invalid".to_owned()];
        raw.advertise_tags = vec!["invalid-tag".to_owned()];
        raw.has_auth_material = true;

        let errors = normalize(raw).expect_err("multiple errors should be collected");

        assert_eq!(errors.len(), 5);
        let joined = errors
            .iter()
            .map(|error| format!("{} {}", error.field, error.message))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!joined.contains("test-placeholder"));
    }

    #[test]
    fn specific_exit_node_and_hostname_length_boundary() {
        let mut raw = empty_raw();
        raw.exit_node = Some("peer-a".to_owned());
        raw.hostname = Some("a".repeat(63));
        let normalized = normalize(raw).expect("specific mode and 63-char hostname");
        assert_eq!(
            normalized.exit_mode,
            ExitMode::Specific("peer-a".to_owned())
        );

        let mut raw = empty_raw();
        raw.hostname = Some("a".repeat(64));
        assert!(normalize(raw).is_err());
    }

    #[test]
    fn https_control_url_requires_a_host() {
        let mut raw = empty_raw();
        raw.control_url = Some("https://".to_owned());
        let errors = normalize(raw).expect_err("empty https host should fail");
        assert_eq!(errors[0].field, "control_url");
    }

    #[test]
    fn auth_material_presence_is_copied_without_validation() {
        let mut raw = empty_raw();
        raw.has_auth_material = true;

        let normalized = normalize(raw).expect("presence flag is not validated");

        assert!(normalized.has_auth_material);
    }
}
