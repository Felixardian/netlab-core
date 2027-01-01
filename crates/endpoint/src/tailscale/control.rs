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

impl TailscaleStatus {
    pub(super) fn from_json(value: &Value) -> TailscaleStatus {
        let strings = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut dns_routes: Vec<(String, Vec<String>)> = value
            .get("dns_routes")
            .and_then(Value::as_object)
            .map(|routes| {
                routes
                    .iter()
                    .map(|(suffix, resolvers)| {
                        (
                            suffix.clone(),
                            resolvers
                                .as_array()
                                .map(|items| {
                                    items
                                        .iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_string)
                                        .collect()
                                })
                                .unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Longest suffix first for split-DNS matching.
        dns_routes.sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
        TailscaleStatus {
            state: value
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            auth_url: value
                .get("auth_url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            ips: strings("ips")
                .iter()
                .filter_map(|ip| ip.parse().ok())
                .collect(),
            dns_name: value
                .get("dns_name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            magic_dns_suffix: value
                .get("magic_dns_suffix")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            cert_domains: strings("cert_domains"),
            dns_resolvers: strings("dns_resolvers"),
            search_domains: strings("search_domains"),
            dns_routes,
            dns_hosts: Default::default(),
            dns_bootstrap: Default::default(),
            exit_node_applied: value
                .get("exit_node_applied")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            prefs_error: value
                .get("prefs_error")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            health: strings("health"),
        }
    }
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
    pub(super) fn from_json(value: &Value) -> TailscalePeer {
        let text = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let strings = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let flag = |key: &str| value.get(key).and_then(Value::as_bool).unwrap_or(false);
        TailscalePeer {
            stable_id: text("stable_id"),
            login_name: text("login_name"),
            display_name: text("display_name"),
            profile_pic_url: text("profile_pic_url"),
            sharee_node: flag("sharee_node"),
            expired: flag("expired"),
            last_seen: value
                .get("last_seen")
                .and_then(Value::as_i64)
                .unwrap_or_default(),
            key_expiry: value
                .get("key_expiry")
                .and_then(Value::as_i64)
                .unwrap_or_default(),
            active: flag("active"),
            rx_bytes: value
                .get("rx_bytes")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            tx_bytes: value
                .get("tx_bytes")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            tags: strings("tags"),
            allowed_ips: strings("allowed_ips"),
            derp_region: text("derp_region"),

            node_key: text("node_key"),
            hostname: text("hostname"),
            dns_name: text("dns_name"),
            os: text("os"),
            user_id: value.get("user_id").and_then(Value::as_i64).unwrap_or(0),
            ips: strings("ips")
                .iter()
                .filter_map(|ip| ip.parse().ok())
                .collect(),
            online: flag("online"),
            exit_node: flag("exit_node"),
            exit_node_option: flag("exit_node_option"),
            peer_api_urls: strings("peer_api_urls"),
            ssh_host_keys: strings("ssh_host_keys"),
            can_receive_files: flag("can_receive_files"),
        }
    }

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

impl TailscalePeers {
    pub(super) fn from_json(value: &Value) -> TailscalePeers {
        TailscalePeers {
            state: value
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            can_share_files: value
                .get("can_share_files")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            self_peer: value
                .get("self")
                .filter(|v| !v.is_null())
                .map(TailscalePeer::from_json),
            peers: value
                .get("peers")
                .and_then(Value::as_array)
                .map(|items| items.iter().map(TailscalePeer::from_json).collect())
                .unwrap_or_default(),
        }
    }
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
// Config mapping (option/tailscale.go -> sidecar JSON)
// ----------------------------------------------------------------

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

/// Map endpoint options to the sidecar start config, listing
/// every unsupported/invalid field at once (official
/// NewEndpoint validation + explicit residuals).
pub(super) fn capability_problems(options: &TailscaleOptions, native: bool) -> Vec<String> {
    let mut problems = Vec::new();
    if !options.tcp_congestion_control.is_empty() {
        problems.push("tcp_congestion_control: neither tsnet nor the native stack exposes a per-endpoint congestion controller".to_string());
    }
    if options.system_interface {
        problems.push(
            "system_interface is unimplemented (the tsnet sidecar runs userspace-only; \
             no system TUN interface is created)"
                .to_string(),
        );
    }
    if !options.system_interface_name.is_empty() {
        problems.push("system_interface_name requires system_interface".into());
    }
    if options.system_interface_mtu != 0 {
        problems.push("system_interface_mtu requires system_interface".into());
    }
    if options.system_interface_gso == Some(true) {
        problems.push("system_interface_gso requires system_interface".into());
    }
    if options.ssh_server_enabled && !native {
        // SbTsnetSSH opens an outbound session. It cannot enforce
        // tailssh host admission or the server-side restrictions.
        let disabled = [
            (options.ssh_disable_pty, "disable_pty"),
            (options.ssh_disable_sftp, "disable_sftp"),
            (options.ssh_disable_forwarding, "disable_forwarding"),
        ]
        .into_iter()
        .filter_map(|(set, name)| set.then_some(name))
        .collect::<Vec<_>>();
        if !disabled.is_empty() {
            problems.push(format!(
                "tailscale.ssh_server: SSH server unavailable: tsnet cannot enforce {}",
                disabled.join(", ")
            ));
        }
    }
    if !options.taildrop_directory.is_empty() {
        let path = expand_env(&options.taildrop_directory);
        if path.trim().is_empty() || path.contains('\0') {
            problems.push("taildrop_directory: empty or invalid expanded path".into());
        }
    }
    // beta.5 DERP surface (official protocol/tailscale/
    // endpoint.go NewEndpoint + tailcat_derp.go
    // newDERPRegion, verified against v1.15.0-beta.6 and
    // reF1nd 347b973): the official conflict rules run
    // first with the official wording; every field that
    // survives them is then rejected explicitly, because
    // upstream tsnet (tailscale.com/tsnet Server) exposes
    // no home-DERP selection, no custom DERP map, no
    // control-DERP suppression and no DERP/WireGuard dialer
    // hook -- SystemDial covers control-plane dials only
    // and explicitly not DERP/WireGuard traffic. Nothing is
    // silently ignored and no debug env knob is abused as
    // a substitute (TS_DEBUG_USE_DERP_ADDR is a single
    // process-global debug address, not DERP map
    // semantics). An empty derp_dialer/wireguard_dialer
    // object is a no-op upstream too (direct dialer with
    // no socket options) and is accepted.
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
    if options.derp_region != 0 {
        problems.push(
            "derp_region is unimplemented (the tsnet sidecar cannot select a home DERP \
             region; netcheck picks it)"
                .into(),
        );
    }
    if !options.derp_servers.is_empty() {
        problems.push(
            "derp_servers is unimplemented (the tsnet sidecar cannot install a custom \
             DERP region; the control server DERP map is used)"
                .into(),
        );
    }
    if options.disable_control_derp_servers {
        problems.push(
            "disable_control_derp_servers is unimplemented (the tsnet sidecar cannot \
             suppress the control server DERP map)"
                .into(),
        );
    }
    if options
        .derp_dialer
        .as_ref()
        .is_some_and(|dialer| !dialer.is_empty())
    {
        problems.push(
            "derp_dialer is unimplemented (the tsnet sidecar dials DERP traffic \
             directly; SystemDial covers control-plane dials only)"
                .into(),
        );
    }
    if options
        .wireguard_dialer
        .as_ref()
        .is_some_and(|dialer| !dialer.is_empty())
    {
        problems.push(
            "wireguard_dialer is unimplemented (the tsnet sidecar dials WireGuard \
             peer traffic directly; SystemDial covers control-plane dials only)"
                .into(),
        );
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

pub fn sidecar_config(
    options: &TailscaleOptions,
    system_dial: Option<(&str, &str)>,
) -> Result<Value, CoreError> {
    let problems = capability_problems(options, false);
    if !problems.is_empty() {
        return Err(msg(format!("tailscale endpoint: {}", problems.join("; "))));
    }
    // Official default state_directory is "tailscale"
    // (protocol/tailscale/endpoint.go NewEndpoint).
    let state_directory = if options.state_directory.is_empty() {
        "tailscale".to_string()
    } else {
        expand_env(&options.state_directory)
    };
    let (callback, token) = system_dial.unwrap_or(("", ""));
    Ok(json!({
        "state_directory": state_directory,
        "ssh_server": options.ssh_server_enabled,
        "taildrop_directory": if options.taildrop_directory.is_empty() {
            "Taildrop".to_owned()
        } else {expand_env(&options.taildrop_directory)},
        "auth_key": options.auth_key,
        "control_url": options.control_url,
        "hostname": options.hostname,
        "ephemeral": options.ephemeral,
        "accept_routes": options.accept_routes,
        "exit_node": options.exit_node,
        "exit_node_allow_lan_access": options.exit_node_allow_lan_access,
        "advertise_routes": options.advertise_routes,
        "advertise_exit_node": options.advertise_exit_node,
        "advertise_tags": options.advertise_tags,
        "listen_port": options.listen_port,
        "relay_server_port": options.relay_server_port,
        "relay_server_static_endpoints": options.relay_server_static_endpoints,
        "system_dial_callback": callback,
        "system_dial_token": token,
    }))
}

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

pub(super) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let padding = chunk.iter().filter(|&&b| b == b'=').count();
        if padding > 2 {
            return None;
        }
        let mut n: u32 = 0;
        for &byte in chunk {
            n = (n << 6) | if byte == b'=' { 0 } else { value(byte)? };
        }
        out.push((n >> 16) as u8);
        if padding < 2 {
            out.push((n >> 8) as u8);
        }
        if padding < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub(super) fn new_token() -> String {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).expect("os rng");
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}
