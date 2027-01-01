//! Split from `tailscale.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// Status
// ----------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct TailscaleStatus {
    pub state: String,
    pub auth_url: String,
    pub ips: Vec<IpAddr>,
    pub dns_name: String,
    pub magic_dns_suffix: String,
    pub cert_domains: Vec<String>,
    pub dns_resolvers: Vec<String>,
    /// Exact local owners (including reverse names), never wildcard routes.
    pub dns_hosts: std::collections::BTreeSet<String>,
    /// Control-specified bootstrap addresses, scoped to one resolver position.
    pub dns_bootstrap: std::collections::BTreeMap<(Option<String>, usize), Vec<IpAddr>>,
    pub search_domains: Vec<String>,
    /// Split-DNS routes: suffix -> resolver addresses (empty
    /// resolver list = handled by MagicDNS itself).
    pub dns_routes: Vec<(String, Vec<String>)>,
    pub exit_node_applied: bool,
    pub prefs_error: String,
    pub health: Vec<String>,
}

// ----------------------------------------------------------------
// Peers (netmap view for api + DERP admission)
// ----------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct TailscalePeer {
    pub stable_id: String,
    /// Node public key, hex (64 chars).
    pub node_key: String,
    pub hostname: String,
    pub dns_name: String,
    pub os: String,
    pub user_id: i64,
    pub login_name: String,
    pub display_name: String,
    pub profile_pic_url: String,
    pub sharee_node: bool,
    pub expired: bool,
    pub last_seen: i64,
    pub key_expiry: i64,
    pub active: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub tags: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub derp_region: String,

    pub ips: Vec<IpAddr>,
    pub online: bool,
    pub exit_node: bool,
    pub exit_node_option: bool,
    pub peer_api_urls: Vec<String>,
    pub ssh_host_keys: Vec<String>,
    pub can_receive_files: bool,
}

impl TailscalePeer {
    pub fn node_key_bytes(&self) -> Option<[u8; 32]> {
        let bytes = hex_decode(&self.node_key)?;
        bytes.try_into().ok()
    }
}

#[derive(Debug, Clone, Default)]
pub struct TailscalePeers {
    pub state: String,
    pub can_share_files: bool,
    pub self_peer: Option<TailscalePeer>,
    pub peers: Vec<TailscalePeer>,
}

pub(super) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |byte: u8| -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

// ----------------------------------------------------------------
// Config validation (option/tailscale.go)
// ----------------------------------------------------------------

#[cfg_attr(not(feature = "with_tailscale"), allow(dead_code))]
pub(super) fn expand_env(value: &str) -> String {
    // os.ExpandEnv equivalent for $VAR and ${VAR}.
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            out.push(ch);
            continue;
        }
        let name: String = if chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            for ch in chars.by_ref() {
                if ch == '}' {
                    break;
                }
                name.push(ch);
            }
            name
        } else {
            let mut name = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_ascii_alphanumeric() || ch == '_' {
                    name.push(ch);
                    chars.next();
                } else {
                    break;
                }
            }
            name
        };
        if name.is_empty() {
            out.push('$');
        } else if let Ok(resolved) = std::env::var(&name) {
            out.push_str(&resolved);
        }
    }
    out
}

/// List every unsupported/invalid field at once (official
/// NewEndpoint validation + explicit residuals).
#[cfg_attr(not(feature = "with_tailscale"), allow(dead_code))]
pub(super) fn capability_problems(options: &TailscaleOptions) -> Vec<String> {
    let mut problems = Vec::new();
    if !options.system_interface && !options.system_interface_name.is_empty() {
        problems.push("system_interface_name requires system_interface".into());
    }
    if !options.system_interface && options.system_interface_mtu != 0 {
        problems.push("system_interface_mtu requires system_interface".into());
    }
    if !options.system_interface && options.system_interface_gso == Some(true) {
        problems.push("system_interface_gso requires system_interface".into());
    }
    if !options.taildrop_directory.is_empty() {
        let path = expand_env(&options.taildrop_directory);
        if path.trim().is_empty() || path.contains('\0') {
            problems.push("taildrop_directory: empty or invalid expanded path".into());
        }
    }
    // Official NewEndpoint conflicts.
    if options.derp_region != 0 {
        if !options.derp_servers.is_empty() {
            problems.push("`derp_region` conflicts with `derp_servers`".into());
        }
        if options.disable_control_derp_servers {
            problems.push("`derp_region` conflicts with `disable_control_derp_servers`".into());
        }
    }
    if let Some(derp_dialer) = &options.derp_dialer {
        if options.derp_servers.is_empty() {
            if options.disable_control_derp_servers {
                problems.push(
                    "`derp_dialer` requires `derp_servers` when \
                     `disable_control_derp_servers` is enabled"
                        .into(),
                );
            }
            if derp_dialer.detour.is_some() && options.derp_region == 0 {
                problems
                    .push("`derp_dialer.detour` requires `derp_region` or `derp_servers`".into());
            }
        }
    }
    if let Some(wireguard_dialer) = &options.wireguard_dialer {
        if wireguard_dialer.detour.is_some() {
            if options.listen_port != 0 {
                problems.push("`wireguard_dialer.detour` conflicts with `listen_port`".into());
            }
            if options.relay_server_port.is_some() {
                problems
                    .push("`wireguard_dialer.detour` conflicts with `relay_server_port`".into());
            }
        }
    }
    for server in &options.derp_servers {
        if server.server.is_empty() {
            problems.push("missing `server` in `derp_servers`".into());
        }
    }
    for route in &options.advertise_routes {
        if route == "0.0.0.0/0" || route == "::/0" {
            problems.push(
                "`advertise_routes` cannot be default, use `advertise_exit_node` instead".into(),
            );
        }
    }
    if options.advertise_exit_node && !options.exit_node.is_empty() {
        problems.push("cannot advertise an exit node and use an exit node at the same time".into());
    }
    for tag in &options.advertise_tags {
        if !tag.starts_with("tag:") || tag.len() == 4 {
            problems.push(format!(
                "invalid advertise_tags entry (must be tag:<name>): {tag}"
            ));
        }
    }
    problems
}

#[cfg_attr(not(feature = "with_tailscale"), allow(dead_code))]
pub(super) fn dialer_problems(dialer: &common::DialerOptions) -> Vec<String> {
    let mut problems = Vec::new();
    if dialer.bind_interface.is_some() {
        problems.push("bind_interface".into());
    }
    if dialer.inet4_bind_address.is_some() {
        problems.push("inet4_bind_address".into());
    }
    if dialer.inet6_bind_address.is_some() {
        problems.push("inet6_bind_address".into());
    }
    if dialer.protect_path.is_some() {
        problems.push("protect_path".into());
    }
    if dialer.routing_mark != 0 {
        problems.push("routing_mark".into());
    }
    if dialer.netns.is_some() {
        problems.push("netns".into());
    }
    if dialer.network_strategy.is_some() {
        problems.push("network_strategy".into());
    }
    if !dialer.network_type.is_empty() {
        problems.push("network_type".into());
    }
    if !dialer.fallback_network_type.is_empty() {
        problems.push("fallback_network_type".into());
    }
    problems
}
