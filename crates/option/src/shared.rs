pub(crate) const LISTEN_KEYS: &[&str] = &[
    "listen",
    "listen_port",
    "bind_interface",
    "routing_mark",
    "reuse_addr",
    "netns",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "tcp_keep_alive_count",
    "udp_gso",
    "tcp_fast_open",
    "tcp_multi_path",
    "udp_fragment",
    "udp_timeout",
    "detour",
    "proxy_protocol",
    "proxy_protocol_accept_no_header",
    // Legacy inbound fields: recognized for the official rejection.
    "sniff",
    "sniff_override_destination",
    "sniff_timeout",
    "domain_strategy",
    "udp_disable_domain_unmapping",
];

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
}

pub(crate) fn invalid(msg: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(msg.into())
}

/// Top-level keys from `option/options.go` `_Options`, plus `providers`
/// which is an SBR/reF1nd extension (not in official sing-box).
pub(crate) const TOP_KEYS: &[&str] = &[
    "$schema",
    "log",
    "dns",
    "ntp",
    "certificate",
    "certificate_providers",
    "http_clients",
    "network_namespaces",
    "endpoints",
    "inbounds",
    "outbounds",
    "providers",
    "route",
    "services",
    "experimental",
];

/// DialerOptions keys (option/outbound.go).
pub(crate) const DIALER_KEYS: &[&str] = &[
    "detour",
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
    "domain_resolver",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "domain_strategy",
    "tcp_keep_alive_count",
    "udp_gso",
];
