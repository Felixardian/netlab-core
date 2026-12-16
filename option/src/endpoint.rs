use crate::*;
use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub tag: String,
    pub kind: EndpointKind,
}

#[derive(Debug, Clone)]
pub enum EndpointKind {
    WireGuard(Box<WireGuardOptions>),
    /// Modeled for validation, not implemented (parse errors).
    Unimplemented {
        type_name: String,
    },
}

/// `option/wireguard.go` WireGuardEndpointOptions (+ DialerOptions).
#[derive(Debug, Clone, Default)]
pub struct WireGuardOptions {
    pub system: bool,
    pub name: String,
    /// 0 = default 1408 (transport/wireguard/endpoint.go NewEndpoint).
    pub mtu: u32,
    pub address: Vec<String>,
    pub private_key: String,
    pub listen_port: u16,
    pub peers: Vec<WireGuardPeer>,
    /// badoption.Duration; None = 5m default (constant.UDPTimeout,
    /// applied in protocol/wireguard/endpoint.go NewEndpoint).
    pub udp_timeout: Option<String>,
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: u32,
    pub workers: i64,
    pub on_demand: bool,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub network: Vec<String>,
}

/// `option/wireguard.go` WireGuardPeer. Note the peer endpoint is
/// `address`+`port` here (not server/server_port).
#[derive(Debug, Clone, Default)]
pub struct WireGuardPeer {
    pub address: String,
    pub port: u16,
    pub public_key: String,
    pub pre_shared_key: String,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive_interval: u16,
    pub reserved: Vec<u8>,
}

pub(crate) fn parse_endpoint(v: &Value, index: usize) -> Result<Endpoint, ConfigError> {
    let obj = obj_of(v, "endpoint")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("endpoint missing type"))?;
    let tag = tag_of(obj, index);
    match ty.as_str() {
        "wireguard" => Ok(Endpoint {
            tag,
            kind: EndpointKind::WireGuard(Box::new(parse_wireguard(obj)?)),
        }),
        "tailscale" | "masque-client" | "masque-server" | "openvpn-client" | "openvpn-server"
        | "openconnect" | "ikev2-client" | "ikev2-server" => {
            let mut keys: Vec<&str> = vec!["type", "tag", "detour", "domain_resolver", "network"];
            keys.extend(DIALER_UNIMPL);
            keys.extend(match ty.as_str() {
                "tailscale" => &[
                    "state_directory",
                    "auth_key",
                    "control_url",
                    "ephemeral",
                    "hostname",
                    "accept_routes",
                    "exit_node",
                    "exit_node_allow_lan_access",
                    "advertise_routes",
                    "advertise_exit_node",
                    "advertise_tags",
                    "listen_port",
                    "relay_server_port",
                    "relay_server_static_endpoints",
                    "system_interface",
                    "system_interface_name",
                    "system_interface_mtu",
                    "udp_timeout",
                    "ssh_server",
                    "taildrop_directory",
                    "on_demand",
                ][..],
                "masque-client" | "masque-server" => &[
                    "system",
                    "name",
                    "mtu",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "server",
                    "server_port",
                    "username",
                    "password",
                    "users",
                    "tls",
                    "protocol",
                    "path",
                    "headers",
                    "version",
                    "disable_version_fallback",
                    "http2_connect_mode",
                    "capsule_include_context_id",
                    "address",
                    "advertise_routes",
                    "udp_timeout",
                    "on_demand",
                    "listen",
                    "listen_port",
                ][..],
                "openvpn-client" | "openvpn-server" => &[
                    "system",
                    "name",
                    "mtu",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "server",
                    "server_port",
                    "mode",
                    "network",
                    "servers",
                    "remote_random",
                    "address",
                    "peer_address",
                    "peer_address_ipv6",
                    "topology",
                    "username",
                    "password",
                    "users",
                    "auth_retry",
                    "static_challenge",
                    "static_key",
                    "static_key_path",
                    "key_direction",
                    "tls",
                    "cipher",
                    "data_ciphers",
                    "auth",
                    "mss_fix",
                    "fragment",
                    "replay_window",
                    "compression",
                    "route_no_pull",
                    "pull_filters",
                    "routes",
                    "redirect_gateway",
                    "block_ipv6",
                    "udp_timeout",
                    "on_demand",
                    "listen",
                    "listen_port",
                ][..],
                "openconnect" => &[
                    "system",
                    "name",
                    "udp_timeout",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "server",
                    "flavor",
                    "username",
                    "password",
                    "auth_group",
                    "cookie",
                    "token",
                    "reported_os",
                    "user_agent",
                    "version",
                    "local_hostname",
                    "mobile",
                    "csd",
                    "hip",
                    "tncc",
                    "fortinet_host_check",
                    "no_udp",
                    "dtls_local_port",
                    "compression_disabled",
                    "compression_mode",
                    "ipv6_disabled",
                    "mtu",
                    "base_mtu",
                    "dpd_interval",
                    "reconnect_timeout",
                    "allow_insecure_crypto",
                    "tls",
                    "form_entries",
                    "on_demand",
                ][..],
                _ => &[
                    "system",
                    "name",
                    "mtu",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                    "server",
                    "server_port",
                    "ike_proposals",
                    "esp_proposals",
                    "post_quantum",
                    "dpd_interval",
                    "ike_lifetime",
                    "child_lifetime",
                    "transport",
                    "nat_traversal_port",
                    "tcp_fallback",
                    "local_id",
                    "remote_id",
                    "certificate",
                    "certificate_path",
                    "pre_shared_key",
                    "username",
                    "password",
                    "users",
                    "client_certificate",
                    "client_certificate_path",
                    "client_key",
                    "client_key_path",
                    "eap_tls",
                    "address",
                    "advertise_routes",
                    "udp_timeout",
                    "on_demand",
                    "listen",
                    "listen_port",
                ][..],
            });
            let mut problems = vec![format!("unimplemented endpoint type: {ty}")];
            for key in obj.keys() {
                if !keys.contains(&key.as_str()) {
                    problems.push(format!("{ty} endpoint: unknown field: {key}"));
                }
            }
            Err(invalid(problems.join("; ")))
        }
        other => Err(invalid(format!("unknown endpoint type: {other}"))),
    }
}

/// option/wireguard.go + protocol/wireguard/endpoint.go +
/// transport/wireguard/endpoint.go validation, problems listed all
/// at once.
pub(crate) fn parse_wireguard(obj: &Map<String, Value>) -> Result<WireGuardOptions, ConfigError> {
    let mut keys = vec![
        "type",
        "tag",
        "system",
        "name",
        "mtu",
        "address",
        "private_key",
        "listen_port",
        "peers",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "workers",
        "on_demand",
        "detour",
        "domain_resolver",
        "network",
    ];
    keys.extend(DIALER_UNIMPL);
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if !keys.contains(&key.as_str()) {
            problems.push(format!("wireguard endpoint: unknown field: {key}"));
        }
    }
    // DialerOptions fields we do not implement (non-empty = error).
    for key in DIALER_UNIMPL {
        if obj.get(*key).is_some_and(|v| {
            !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
        }) {
            problems.push(format!("wireguard endpoint: unimplemented field: {key}"));
        }
    }
    let mut wg = WireGuardOptions {
        system: get_bool(obj, "system"),
        name: get_str(obj, "name").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        private_key: get_str(obj, "private_key").unwrap_or_default(),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        on_demand: get_bool(obj, "on_demand"),
        detour: get_str(obj, "detour").filter(|d| !d.is_empty()),
        network: get_str_list(obj, "network"),
        ..Default::default()
    };
    wg.mtu = match obj.get("mtu") {
        None => 0,
        Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(n) => n,
            None => {
                problems.push("wireguard endpoint: mtu must be an unsigned integer".into());
                0
            }
        },
    };
    wg.listen_port = match obj.get("listen_port") {
        None => 0,
        Some(_) => match get_u16(obj, "listen_port") {
            Some(n) => n,
            None => {
                problems.push("wireguard endpoint: listen_port must be 0-65535".into());
                0
            }
        },
    };
    wg.udp_nat_max = match obj.get("udp_nat_max") {
        None => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| {
                problems.push("wireguard endpoint: udp_nat_max must be an unsigned integer".into());
                0
            }),
    };
    wg.workers = match obj.get("workers") {
        None => 0,
        Some(v) => v.as_i64().unwrap_or_else(|| {
            problems.push("wireguard endpoint: workers must be an integer".into());
            0
        }),
    };
    // transport/wireguard/endpoint.go: missing private key / decode.
    if wg.private_key.is_empty() {
        problems.push("missing private key".into());
    } else {
        match base64_decode_strict(&wg.private_key) {
            Some(bytes) if bytes.len() == 32 => {}
            Some(bytes) => problems.push(format!(
                "invalid private key, required 32 bytes, got {}",
                bytes.len()
            )),
            None => problems.push("decode private key: illegal base64 data".into()),
        }
    }
    for prefix in &wg.address {
        if parse_cidr(prefix).is_none() {
            problems.push(format!(
                "wireguard endpoint: invalid address prefix: {prefix}"
            ));
        }
    }
    // protocol/wireguard/endpoint.go NewEndpoint conflict.
    if wg.detour.is_some() && wg.listen_port != 0 {
        problems.push("`listen_port` is conflict with `detour`".into());
    }
    for (key, value) in [
        ("udp_mapping", &wg.udp_mapping),
        ("udp_filtering", &wg.udp_filtering),
    ] {
        if !matches!(
            value.as_str(),
            "" | "endpoint_independent" | "address_dependent" | "address_and_port_dependent"
        ) {
            problems.push(format!(
                "wireguard endpoint: {key}: unknown UDP NAT behavior: {value}"
            ));
        }
    }
    wg.udp_timeout = match obj.get("udp_timeout") {
        None => None,
        Some(Value::String(s)) if parse_duration(s).is_some() => Some(s.clone()),
        Some(_) => {
            problems.push("wireguard endpoint: invalid udp_timeout".into());
            None
        }
    };
    wg.domain_resolver = match opt_resolver(obj) {
        Ok(r) => r,
        Err(e) => {
            problems.push(e.to_string());
            None
        }
    };
    if let Some(peers) = obj.get("peers") {
        match peers.as_array() {
            None => problems.push("wireguard endpoint: peers must be an array".into()),
            Some(peers) => {
                for (i, peer) in peers.iter().enumerate() {
                    match parse_wireguard_peer(peer, i) {
                        Ok(peer) => wg.peers.push(peer),
                        Err(e) => problems.push(e.to_string()),
                    }
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(wg)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

pub(crate) fn parse_wireguard_peer(v: &Value, index: usize) -> Result<WireGuardPeer, ConfigError> {
    let obj = obj_of(v, "wireguard peer")?;
    let mut problems: Vec<String> = Vec::new();
    for key in obj.keys() {
        if ![
            "address",
            "port",
            "public_key",
            "pre_shared_key",
            "allowed_ips",
            "persistent_keepalive_interval",
            "reserved",
        ]
        .contains(&key.as_str())
        {
            problems.push(format!("wireguard peer {index}: unknown field: {key}"));
        }
    }
    let mut peer = WireGuardPeer {
        address: get_str(obj, "address").unwrap_or_default(),
        public_key: get_str(obj, "public_key").unwrap_or_default(),
        pre_shared_key: get_str(obj, "pre_shared_key").unwrap_or_default(),
        allowed_ips: get_str_list(obj, "allowed_ips"),
        ..Default::default()
    };
    peer.port = match obj.get("port") {
        None => 0,
        Some(_) => get_u16(obj, "port").unwrap_or_else(|| {
            problems.push(format!("wireguard peer {index}: port must be 0-65535"));
            0
        }),
    };
    peer.persistent_keepalive_interval = match obj.get("persistent_keepalive_interval") {
        None => 0,
        Some(_) => get_u16(obj, "persistent_keepalive_interval").unwrap_or_else(|| {
            problems.push(format!(
                "wireguard peer {index}: persistent_keepalive_interval must be 0-65535"
            ));
            0
        }),
    };
    // transport/wireguard/endpoint.go peer key validation.
    match base64_decode_strict(&peer.public_key) {
        Some(bytes) if bytes.len() == 32 => {}
        Some(bytes) => problems.push(format!(
            "invalid public key for peer {index}, required 32 bytes, got {}",
            bytes.len()
        )),
        None => problems.push(format!(
            "decode public key for peer {index}: illegal base64 data"
        )),
    }
    if !peer.pre_shared_key.is_empty() {
        match base64_decode_strict(&peer.pre_shared_key) {
            Some(bytes) if bytes.len() == 32 => {}
            Some(bytes) => problems.push(format!(
                "invalid pre shared key for peer {index}, required 32 bytes, got {}",
                bytes.len()
            )),
            None => problems.push(format!(
                "decode pre shared key for peer {index}: illegal base64 data"
            )),
        }
    }
    if peer.allowed_ips.is_empty() {
        problems.push(format!("missing allowed ips for peer {index}"));
    }
    for prefix in &peer.allowed_ips {
        if parse_cidr(prefix).is_none() {
            problems.push(format!(
                "wireguard peer {index}: invalid allowed_ips prefix: {prefix}"
            ));
        }
    }
    if let Some(reserved) = obj.get("reserved") {
        match reserved.as_array() {
            Some(values) => {
                for value in values {
                    match value.as_u64().and_then(|n| u8::try_from(n).ok()) {
                        Some(n) => peer.reserved.push(n),
                        None => {
                            problems.push(format!("wireguard peer {index}: reserved must be bytes"))
                        }
                    }
                }
            }
            None => problems.push(format!("wireguard peer {index}: reserved must be an array")),
        }
        if !peer.reserved.is_empty() && peer.reserved.len() != 3 {
            problems.push(format!(
                "invalid reserved value for peer {index}, required 3 bytes, got {}",
                peer.reserved.len()
            ));
        }
    }
    if problems.is_empty() {
        Ok(peer)
    } else {
        Err(invalid(problems.join("; ")))
    }
}
