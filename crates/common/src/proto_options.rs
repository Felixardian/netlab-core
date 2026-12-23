//! Protocol user/realm/masquerade/cloudflared/group-
//! provider declarations + strict base64/UUID parsing.
//! Sunk from option (Builder convergence B5): proto
//! consumes the stable types from common; option parses
//! JSON into them and re-exports the old paths.
//! Hy2Realm::validate returns the message text; option
//! wraps it in ConfigError at the parse site (same text).

use crate::{DialerOptions, DomainResolver, HttpClientRef};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct User {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

/// Users with a display name (trojan/vless/vmess/anytls/hy2/tuic/
/// shadowtls/shadowsocks user lists in their option files).
#[derive(Debug, Clone, Default)]
pub struct NamedUser {
    pub name: String,
    pub password: String,
    /// option/snell.go SnellUser.UserKey.
    pub userkey: String,
    pub uuid: String,
    pub alter_id: i64,
    pub flow: String,
    /// option/snell.go SnellUser.PSK (psk multi-user auth).
    pub psk: String,
}

/// option/shadowsocks.go ShadowsocksDestination (EIH relay).
#[derive(Debug, Clone, Default)]
pub struct SsDestination {
    pub name: String,
    pub password: String,
    pub server: String,
    pub server_port: u16,
}

/// option/hysteria2.go Hysteria2Masquerade.
#[derive(Debug, Clone, Default)]
pub struct Masquerade {
    /// "file" | "proxy" | "string"
    pub kind: String,
    pub directory: String,
    pub url: String,
    pub rewrite_host: bool,
    pub status_code: i64,
    pub headers: Vec<(String, String)>,
    pub content: String,
}

#[derive(Debug, Clone, Default)]
pub struct CloudflaredDialer {
    pub detour: Option<String>,
    pub dialer: DialerOptions,
}

/// `option/cloudflared.go` CloudflaredInboundOptions. Token-only
/// remotely-managed tunnel: ingress rules are pushed by
/// Cloudflare (updateConfiguration), origin services are dialed
/// through `tunnel_dialer`, edge connections through
/// `control_dialer`. Defaults follow the cloudflared library
/// (ha_connections 4, protocol auto = QUIC with HTTP/2
/// fallback, grace_period 30s capped at 3m, datagram_version
/// v3); empty/zero fields mean "library default".
#[derive(Debug, Clone, Default)]
pub struct CloudflaredOptions {
    pub token: String,
    /// 0 = default (4). connIndex on the wire is UInt8.
    pub ha_connections: u32,
    /// "", "auto", "quic", "http2" or legacy "h2mux"
    /// (upgraded to http2 with a warning, as upstream does).
    pub protocol: String,
    pub post_quantum: bool,
    /// 0 = auto, 4 or 6.
    pub edge_ip_version: i64,
    /// "", "v2" or "v3".
    pub datagram_version: String,
    pub grace_period: Option<std::time::Duration>,
    /// Edge region prefix ("us", "fed", ...); empty = global.
    pub region: String,
    pub control_dialer: CloudflaredDialer,
    pub tunnel_dialer: CloudflaredDialer,
}

/// Hysteria2Realm (option/hysteria2.go): NAT-traversal
/// rendezvous via realm server + STUN (sing-quic
/// hysteria2/realm).
#[derive(Debug, Clone, Default)]
pub struct Hy2Realm {
    pub server_url: String,
    pub token: String,
    pub realm_id: String,
    pub stun_servers: Vec<String>,
    pub ip_version: i64,
    pub port_mapping_enabled: bool,
    pub port_mapping_timeout: Option<String>,
    pub port_mapping_lifetime: Option<String>,
    pub stun_domain_resolver: Option<DomainResolver>,
    pub http_client: Option<HttpClientRef>,
}

impl Hy2Realm {
    /// sing-quic realm.NewServer/NewClient + hysteria2
    /// client.go validation, listed together.
    pub fn validate(&self, what: &str) -> Result<(), String> {
        let mut problems = Vec::new();
        if self.server_url.is_empty() {
            problems.push("control server URL is required".to_string());
        }
        if self.realm_id.is_empty() {
            problems.push("realm ID is required".to_string());
        }
        if self.stun_servers.is_empty() {
            problems.push("at least one STUN server is required".to_string());
        }
        if !matches!(self.ip_version, 0 | 4 | 6) {
            problems.push(format!("invalid IP version: {}", self.ip_version));
        }
        if self.ip_version == 6 && self.port_mapping_enabled {
            problems.push("port mapping requires IPv4".to_string());
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!("{what} realm: {}", problems.join("; ")))
        }
    }
}

pub fn base64_decode_strict(s: &str) -> Option<Vec<u8>> {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                pad += 1;
                if i < 2 {
                    return None;
                }
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = TABLE.iter().position(|&t| t == c)? as u32;
            }
        }
        if pad > 2 {
            return None;
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub(crate) const QUIC_KEYS: &[&str] = &[
    "idle_timeout",
    "keep_alive_period",
    "stream_receive_window",
    "connection_receive_window",
    "max_concurrent_streams",
    "initial_packet_size",
    "disable_path_mtu_discovery",
];

pub(crate) fn parse_memory_bytes(v: &Value) -> Option<u64> {
    // byteformats.MemoryBytes: plain number, or string with a
    // B/KB/MB/GB (decimal) or KiB/MiB/GiB (binary) suffix.
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    let (num, mult) = [
        ("KiB", 1u64 << 10),
        ("MiB", 1 << 20),
        ("GiB", 1 << 30),
        ("KB", 1_000),
        ("MB", 1_000_000),
        ("GB", 1_000_000_000),
        ("B", 1),
    ]
    .iter()
    .find_map(|(suffix, mult)| s.strip_suffix(suffix).map(|n| (n.trim(), *mult)))
    .unwrap_or((s, 1));
    num.parse::<f64>().ok().map(|n| (n * mult as f64) as u64)
}

/// option/udp_over_tcp.go UDPOverTCPOptions: bool or
/// {enabled, version} (version enum 1,2; 0 = default uot.Version=2).
pub(crate) fn parse_udp_over_tcp(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<(bool, i64), ConfigError> {
    match obj.get("udp_over_tcp") {
        None => Ok((false, 0)),
        Some(Value::Bool(enabled)) => Ok((*enabled, 0)),
        Some(v) => {
            let map = obj_of(v, "udp_over_tcp")?;
            check_keys(map, &["enabled", "version"], "udp_over_tcp")?;
            let version = map.get("version").and_then(Value::as_i64).unwrap_or(0);
            if ![0, 1, 2].contains(&version) {
                return Err(invalid(format!(
                    "{what}: unknown udp_over_tcp version: {version}"
                )));
            }
            Ok((get_bool(map, "enabled"), version))
        }
    }
}

/// sing byteformats.NetworkBytesCompat (option/hysteria.go up/down):
/// plain number is bytes/s; strings carry a bit/byte rate suffix
/// ("100 Mbps", "1 Gbps", "500 KBps", ...). Returns bytes/s.
pub(crate) fn parse_network_bytes(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    // Longest suffix first; bit rates divide by 8.
    const SUFFIXES: &[(&str, f64)] = &[
        ("Gbps", 125_000_000.0),
        ("Mbps", 125_000.0),
        ("Kbps", 125.0),
        ("gbps", 125_000_000.0),
        ("mbps", 125_000.0),
        ("kbps", 125.0),
        ("GBps", 1_000_000_000.0),
        ("MBps", 1_000_000.0),
        ("KBps", 1_000.0),
        ("bps", 0.125),
        ("Bps", 1.0),
    ];
    for (suffix, mult) in SUFFIXES {
        if let Some(num) = s.strip_suffix(suffix) {
            return num.trim().parse::<f64>().ok().map(|n| (n * mult) as u64);
        }
    }
    s.parse::<f64>().ok().map(|n| n as u64)
}

/// badoption.Duration field: string ("30s") or number
/// (nanoseconds). Returns the normalized string form;
/// zero is kept (callers decide whether 0 means unset).
pub(crate) fn parse_duration_field(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<String>, ConfigError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            // D-08: a negative badoption.Duration decodes
            // upstream; rotation only fires for > 0
            // (managed_transport.go), so negative is
            // set-but-disabled, uniformly at all four
            // connection_rotation_interval sites.
            let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
            if parse_duration(unsigned).is_none() {
                return Err(invalid(format!("{what}: invalid {field}: {text}")));
            }
            Ok(Some(text.clone()))
        }
        Some(Value::Number(number)) => {
            let nanos = number
                .as_u64()
                .ok_or_else(|| invalid(format!("{what}: invalid {field}: {number}")))?;
            Ok(Some(format!("{nanos}ns")))
        }
        Some(_) => Err(invalid(format!("{what}: invalid {field}"))),
    }
}

/// Non-zero duration including negative (official
/// `!= 0` checks on badoption.Duration).
pub(crate) fn duration_is_nonzero(text: &str) -> bool {
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    parse_duration(unsigned).is_some_and(|d| !d.is_zero())
}

pub(crate) fn parse_quic(obj: &Map<String, Value>, what: &str) -> Result<QuicOptions, ConfigError> {
    for field in ["idle_timeout", "keep_alive_period"] {
        if let Some(v) = get_str(obj, field) {
            if parse_duration(&v).is_none() {
                return Err(invalid(format!("{what}: invalid {field}: {v}")));
            }
        }
    }
    let window = |field: &str| -> Result<Option<u64>, ConfigError> {
        match obj.get(field) {
            None => Ok(None),
            // Go/reF1nd: explicit 0 means unset (default window).
            Some(v) => parse_memory_bytes(v)
                .map(|n| (n > 0).then_some(n))
                .ok_or_else(|| invalid(format!("{what}: invalid {field}"))),
        }
    };
    Ok(QuicOptions {
        idle_timeout: get_str(obj, "idle_timeout"),
        keep_alive_period: get_str(obj, "keep_alive_period"),
        stream_receive_window: window("stream_receive_window")?,
        connection_receive_window: window("connection_receive_window")?,
        max_concurrent_streams: get_i64_opt(obj, "max_concurrent_streams", what)?.unwrap_or(0),
        initial_packet_size: get_i64_opt(obj, "initial_packet_size", what)?.unwrap_or(0),
        disable_path_mtu_discovery: get_bool(obj, "disable_path_mtu_discovery"),
    })
}

/// Strict UUID (hyphenated or 32 hex digits), as gofrs/uuid FromString
/// accepts in protocol/tuic/outbound.go.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || (s.contains('-') && s.len() != 36) {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// `option/group.go` GroupCommonOption provider binding.
#[derive(Debug, Clone, Default)]
pub struct GroupProviders {
    pub providers: Vec<String>,
    pub exclude: Option<String>,
    pub include: Option<String>,
    pub use_all_providers: bool,
}
