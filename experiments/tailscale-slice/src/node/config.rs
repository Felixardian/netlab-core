//! Strict endpoint-object adapter. Enrollment is supplied separately in memory.
use super::{LocalPolicy, Policy};
use netlab_endpoint_config::{self as endpoint, ConfigError, RawEndpointConfig};
use serde::Deserialize;
use std::sync::Arc;
use tailscale::Config;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "tag")]
    _tag: Option<String>,
    state_directory: Option<String>,
    hostname: Option<String>,
    control_url: Option<String>,
    ephemeral: Option<bool>,
    accept_routes: Option<bool>,
    accept_dns: Option<bool>,
    exit_node: Option<String>,
    exit_node_allow_lan_access: Option<bool>,
    #[serde(default)]
    advertise_routes: Vec<String>,
    advertise_exit_node: Option<bool>,
    #[serde(default)]
    advertise_tags: Vec<String>,
    listen_port: Option<u16>,
}

fn problem(field: &str, reason: &str) -> ConfigError {
    ConfigError {
        field: field.into(),
        message: reason.into(),
    }
}

/// Only an in-memory device is supported. No state is loaded from the host.
pub(super) struct Prepared {
    pub device: Config,
    pub policy: Arc<Policy>,
}

impl Prepared {
    pub fn parse(json: &str, local: LocalPolicy, enrolled: bool) -> Result<Self, Vec<ConfigError>> {
        let o: Options = serde_json::from_str(json)
            .map_err(|_| vec![problem("endpoint", "invalid or unsupported JSON field")])?;
        let raw = RawEndpointConfig {
            state_dir: o.state_directory,
            hostname: o.hostname,
            control_url: o.control_url,
            ephemeral: o.ephemeral,
            accept_routes: o.accept_routes,
            accept_dns: o.accept_dns,
            exit_node: o.exit_node,
            exit_node_allow_lan_access: o.exit_node_allow_lan_access,
            advertise_routes: o.advertise_routes,
            advertise_exit_node: o.advertise_exit_node,
            advertise_tags: o.advertise_tags,
            listen_port: o.listen_port,
            has_auth_material: enrolled,
        };
        let mut errors = Vec::new();
        if o.kind != "tailscale" {
            errors.push(problem("type", "expected tailscale"));
        }
        if raw.ephemeral != Some(true) {
            errors.push(problem("ephemeral", "only ephemeral devices are supported"));
        }
        if raw.state_dir.as_ref().is_some_and(|s| !s.trim().is_empty()) {
            errors.push(problem(
                "state_directory",
                "persistent storage is not connected",
            ));
        }
        if raw.listen_port.unwrap_or_default() != 0 {
            errors.push(problem("listen_port", "fixed underlay port is unsupported"));
        }
        if !raw.advertise_routes.is_empty() {
            errors.push(problem(
                "advertise_routes",
                "route advertisement is unsupported",
            ));
        }
        if raw.advertise_exit_node == Some(true) {
            errors.push(problem(
                "advertise_exit_node",
                "exit advertisement is unsupported",
            ));
            if raw.exit_node.as_ref().is_some_and(|s| !s.trim().is_empty()) {
                errors.push(problem(
                    "exit_node",
                    "cannot use and advertise an exit together",
                ));
            }
        }
        if local.lan.iter().any(|net| net.prefix_len() == 0) {
            errors.push(problem("lan", "a local prefix cannot be a default route"));
        }
        if raw.exit_node_allow_lan_access == Some(true) && local.lan.is_empty() {
            errors.push(problem("lan", "supply actual LAN prefixes for LAN access"));
        }
        let config = match endpoint::normalize(raw) {
            Ok(c) => c,
            Err(mut problems) => {
                errors.append(&mut problems);
                return Err(errors);
            }
        };
        let mut device = Config {
            ephemeral: config.ephemeral,
            requested_hostname: Some(if config.hostname.is_empty() {
                format!("n{:016x}", rand::random::<u64>())
            } else {
                config.hostname.clone()
            }),
            requested_tags: config.advertise_tags.clone(),
            ..Default::default()
        };
        if let Some(server) = &config.control_url {
            match server.parse() {
                Ok(url) => {
                    device.control_server_url = url;
                    let url = &device.control_server_url;
                    if !url.username().is_empty()
                        || url.password().is_some()
                        || url.query().is_some()
                        || url.fragment().is_some()
                        || (url.scheme() == "http" && url.host_str() != Some("localhost"))
                    {
                        errors.push(problem(
                            "control",
                            "expected a plain control server address",
                        ));
                    }
                }
                Err(_) => errors.push(problem("control", "invalid control server address")),
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let expected = tailscale::keys::NodeState::from(&device.key_state)
            .node_keys
            .public;
        Ok(Self {
            device,
            policy: Arc::new(Policy::new(config, local, expected)),
        })
    }
}
