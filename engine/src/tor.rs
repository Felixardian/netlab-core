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
//! - `torrc`: only `DataDirectory` is mapped (when
//!   `data_directory` is empty); every other key is an explicit
//!   error listing all unsupported keys.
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

/// Validate field mapping; returns the effective data
/// directory. Pure, so config errors are testable offline.
pub fn validate(params: &TorParams) -> Result<String, CoreError> {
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
    let mut unsupported_torrc: Vec<String> = Vec::new();
    for (key, value) in &params.torrc {
        if key.eq_ignore_ascii_case("DataDirectory") {
            if data_directory.is_empty() {
                data_directory = value.clone();
            }
        } else {
            unsupported_torrc.push(key.clone());
        }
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
        Ok(data_directory)
    } else {
        Err(msg(format!("tor outbound: {}", problems.join("; "))))
    }
}

pub type TorClient = arti_client::TorClient<tor_rtcompat::PreferredRuntime>;

/// Bootstrap an Arti client. Network access happens here; the
/// first dial pays it.
pub async fn bootstrap(data_directory: &str) -> Result<Arc<TorClient>, CoreError> {
    let config = if data_directory.is_empty() {
        arti_client::TorClientConfig::default()
    } else {
        let base = std::path::Path::new(data_directory);
        arti_client::config::TorClientConfigBuilder::from_directories(
            base.join("arti-state"),
            base.join("arti-cache"),
        )
        .build()
        .map_err(|error| msg(format!("tor outbound: arti config: {error}")))?
    };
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
        assert_eq!(validate(&params()).unwrap(), "");
        let mut p = params();
        p.torrc = vec![("DataDirectory".into(), "/tmp/tor-data".into())];
        assert_eq!(validate(&p).unwrap(), "/tmp/tor-data");
        // data_directory wins over torrc DataDirectory.
        p.data_directory = "/tmp/other".into();
        assert_eq!(validate(&p).unwrap(), "/tmp/other");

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
