//! Tor outbound via Arti (arti-client), user decision
//! 2026-12-17. Official `protocol/tor/outbound.go` spawns a tor
//! process (cretz/bine) and dials its local SOCKS5; here the
//! Tor client is embedded instead. Field mapping against
//! official `option/tor.go`:
//!
//! - `data_directory`: Arti state+cache directories under it
//!   (`<dir>/arti-state`, `<dir>/arti-cache`). Empty uses Arti
//!   defaults (platform data/cache dirs).
//! - `executable_path` / `extra_args`: external-process fields,
//!   explicit error (no tor process is spawned).
//! - `torrc`: `DataDirectory` (when `data_directory` is
//!   empty), vanilla `Bridge` lines and `UseBridges` map to
//!   Arti bridge config; pluggable-transport bridges
//!   (obfs4/snowflake/...) are an explicit error (no
//!   pt-client / external PT binary), and every other key is
//!   an explicit error listing all unsupported keys.
//! - `detour`: explicit error (Arti relay connections cannot be
//!   routed through another outbound; no transport hook).
//! - `domain_resolver`: explicit error (names resolve inside
//!   Tor; there is no server address to resolve locally).
//! - Dialer socket options (bind_interface, protect_path,
//!   routing_mark, netns, network_type, ...): Arti owns its
//!   sockets, so setting them is an explicit error instead of
//!   silently ignoring. In particular the Android
//!   protect_socket callback does not apply to Arti relay
//!   connections (deviation; same limitation as an external tor
//!   process under libbox).
//! - UDP: unsupported, matching official ListenPacket
//!   (os.ErrInvalid).
//!
//! Bootstrap happens lazily on first dial, once per outbound
//! tag, and is cached for the engine lifetime. Clearnet and
//! .onion targets both go through `TorClient::connect`.

use common::{msg, BoxStream, CoreError, Target};
use std::sync::Arc;

pub struct TorParams {
    pub executable_path: String,
    pub extra_args: Vec<String>,
    pub data_directory: String,
    pub torrc: Vec<(String, String)>,
    pub detour: Option<String>,
    pub domain_resolver: bool,
}

/// Effective Arti configuration from the tor outbound fields.
#[derive(Debug, Clone, PartialEq)]
pub struct TorConfig {
    pub data_directory: String,
    /// Vanilla bridge lines (torrc `Bridge` values).
    pub bridges: Vec<String>,
    pub use_bridges: Option<bool>,
}

/// Validate field mapping; returns the effective Arti
/// config. Pure, so config errors are testable offline.
pub fn validate(params: &TorParams) -> Result<TorConfig, CoreError> {
    let mut problems: Vec<String> = Vec::new();
    if !params.executable_path.is_empty() {
        problems.push(format!(
            "executable_path ({}) is not supported: tor is embedded via Arti, no tor process is spawned",
            params.executable_path
        ));
    }
    if !params.extra_args.is_empty() {
        problems.push(format!(
            "extra_args ({}) is not supported: tor is embedded via Arti, no tor process is spawned",
            params.extra_args.join(" ")
        ));
    }
    if let Some(detour) = &params.detour {
        problems.push(format!(
            "detour ({detour}) is not supported: Arti relay connections cannot be routed through another outbound"
        ));
    }
    if params.domain_resolver {
        problems.push("domain_resolver is not supported: names resolve inside Tor".to_string());
    }
    let mut data_directory = params.data_directory.clone();
    let mut bridges: Vec<String> = Vec::new();
    let mut use_bridges: Option<bool> = None;
    let mut unsupported_torrc: Vec<String> = Vec::new();
    for (key, value) in &params.torrc {
        if key.eq_ignore_ascii_case("DataDirectory") {
            if data_directory.is_empty() {
                data_directory = value.clone();
            }
        } else if key.eq_ignore_ascii_case("Bridge") {
            // torrc Bridge value is the bridge line without
            // the leading keyword. A leading transport name
            // (obfs4, snowflake, ...) needs a pluggable
            // transport client Arti does not embed here.
            let first = value.split_whitespace().next().unwrap_or_default();
            let vanilla = first.contains(':') || first.starts_with('[');
            if !vanilla {
                problems.push(format!(
                    "torrc Bridge with pluggable transport {first} is not supported by the Arti backend (vanilla bridges only)"
                ));
            } else if value
                .parse::<arti_client::config::BridgeConfigBuilder>()
                .is_err()
            {
                problems.push(format!("torrc Bridge line is invalid: {value}"));
            } else {
                bridges.push(value.clone());
            }
        } else if key.eq_ignore_ascii_case("UseBridges") {
            match value.trim() {
                "1" | "true" => use_bridges = Some(true),
                "0" | "false" => use_bridges = Some(false),
                other => problems.push(format!(
                    "torrc UseBridges value {other} is not supported (0 or 1)"
                )),
            }
        } else {
            unsupported_torrc.push(key.clone());
        }
    }
    if use_bridges == Some(true) && bridges.is_empty() {
        problems.push("torrc UseBridges 1 with no Bridge lines".to_string());
    }
    if !unsupported_torrc.is_empty() {
        problems.push(format!(
            "torrc keys not supported by the Arti backend: {}",
            unsupported_torrc.join(", ")
        ));
    }
    // Dialer socket options Arti cannot honor.
    let dialer = common::current_dialer_options();
    let mut socket_fields: Vec<&str> = Vec::new();
    if dialer.bind_interface.is_some() {
        socket_fields.push("bind_interface");
    }
    if dialer.inet4_bind_address.is_some() {
        socket_fields.push("inet4_bind_address");
    }
    if dialer.inet6_bind_address.is_some() {
        socket_fields.push("inet6_bind_address");
    }
    if dialer.protect_path.is_some() {
        socket_fields.push("protect_path");
    }
    if dialer.routing_mark != 0 {
        socket_fields.push("routing_mark");
    }
    if dialer.effective_netns_path().is_some() {
        socket_fields.push("netns");
    }
    if dialer.tcp_fast_open {
        socket_fields.push("tcp_fast_open");
    }
    if dialer.tcp_multi_path {
        socket_fields.push("tcp_multi_path");
    }
    if !dialer.network_type.is_empty() || !dialer.fallback_network_type.is_empty() {
        socket_fields.push("network_type");
    }
    if !socket_fields.is_empty() {
        problems.push(format!(
            "dialer fields not supported by the Arti backend: {}",
            socket_fields.join(", ")
        ));
    }
    if problems.is_empty() {
        Ok(TorConfig {
            data_directory,
            bridges,
            use_bridges,
        })
    } else {
        Err(msg(format!("tor outbound: {}", problems.join("; "))))
    }
}

pub type TorClient = arti_client::TorClient<tor_rtcompat::PreferredRuntime>;

/// Bootstrap an Arti client. Network access happens here; the
/// first dial pays it.
pub async fn bootstrap(config: &TorConfig) -> Result<Arc<TorClient>, CoreError> {
    let mut builder = if config.data_directory.is_empty() {
        arti_client::TorClientConfig::builder()
    } else {
        let base = std::path::Path::new(&config.data_directory);
        arti_client::config::TorClientConfigBuilder::from_directories(
            base.join("arti-state"),
            base.join("arti-cache"),
        )
    };
    for bridge in &config.bridges {
        let parsed: arti_client::config::BridgeConfigBuilder = bridge
            .parse()
            .map_err(|error| msg(format!("tor outbound: bridge line: {error}")))?;
        builder.bridges().bridges().push(parsed);
    }
    if let Some(use_bridges) = config.use_bridges {
        builder
            .bridges()
            .enabled(arti_client::config::BoolOrAuto::Explicit(use_bridges));
    }
    let config = builder
        .build()
        .map_err(|error| msg(format!("tor outbound: arti config: {error}")))?;
    arti_client::TorClient::create_bootstrapped(config)
        .await
        .map_err(|error| msg(format!("tor outbound: arti bootstrap failed: {error}")))
}

pub async fn dial(client: &TorClient, target: &Target) -> Result<BoxStream, CoreError> {
    let stream = client
        .connect((target.host.as_str(), target.port))
        .await
        .map_err(|error| {
            msg(format!(
                "tor outbound: connect {}:{} via tor failed: {error}",
                target.host, target.port
            ))
        })?;
    Ok(Box::pin(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> TorParams {
        TorParams {
            executable_path: String::new(),
            extra_args: Vec::new(),
            data_directory: String::new(),
            torrc: Vec::new(),
            detour: None,
            domain_resolver: false,
        }
    }

    #[test]
    fn tor_field_mapping_errors_list_all() {
        assert_eq!(validate(&params()).unwrap().data_directory, "");
        let mut p = params();
        p.torrc = vec![("DataDirectory".into(), "/tmp/tor-data".into())];
        assert_eq!(validate(&p).unwrap().data_directory, "/tmp/tor-data");
        // data_directory wins over torrc DataDirectory.
        p.data_directory = "/tmp/other".into();
        assert_eq!(validate(&p).unwrap().data_directory, "/tmp/other");
        // Vanilla Bridge + UseBridges map to Arti bridges.
        let mut p = params();
        p.torrc = vec![
            (
                "Bridge".into(),
                "192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567".into(),
            ),
            ("UseBridges".into(), "1".into()),
        ];
        let config = validate(&p).unwrap();
        assert_eq!(config.bridges.len(), 1);
        assert_eq!(config.use_bridges, Some(true));
        // UseBridges without bridges is an explicit error.
        let mut p = params();
        p.torrc = vec![("UseBridges".into(), "1".into())];
        assert!(validate(&p).is_err());

        let mut p = params();
        p.executable_path = "/usr/bin/tor".into();
        p.extra_args = vec!["--SocksPort".into(), "9050".into()];
        p.detour = Some("proxy".into());
        p.domain_resolver = true;
        p.torrc = vec![
            ("SocksPort".into(), "9050".into()),
            ("Bridge".into(), "obfs4 1.2.3.4:443".into()),
        ];
        let error = validate(&p).unwrap_err().to_string();
        for want in [
            "executable_path",
            "extra_args",
            "detour",
            "domain_resolver",
            "SocksPort",
            "Bridge",
        ] {
            assert!(error.contains(want), "{want} missing in {error}");
        }
    }
}
