//! Protocol user/realm/masquerade/cloudflared/group-
//! provider declarations + strict base64/UUID parsing.
//! Sunk from option (Builder convergence B5): proto
//! consumes the stable types from common; option parses
//! JSON into them and re-exports the old paths.
//! Hy2Realm::validate returns the message text; option
//! wraps it in ConfigError at the parse site (same text).

use crate::{DerpServerOptions, DialerOptions, DomainResolver, HttpClientRef};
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
    pub domain_resolver: Option<crate::DomainResolver>,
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

/// `option/tailcat.go` TailcatDERPOptions: exactly one of
/// `derp_region` (DERP map fetched from `derp_map_url`,
/// default https://tailcat.dev/derpmap.json, through
/// `http_client`) or `derp_servers` (generic DERP server
/// entries, TLS on unless the entry's tls disables it).
#[derive(Debug, Clone, Default)]
pub struct TailcatDerpOptions {
    pub derp_map_url: String,
    pub derp_region: i64,
    pub derp_servers: Vec<DerpServerOptions>,
    pub http_client: Option<HttpClientRef>,
}

impl TailcatDerpOptions {
    /// protocol/tailscale/tailcat_derp.go newTailcatDERP
    /// conflict rules (official wording).
    pub fn validate(&self) -> Result<(), String> {
        if !self.derp_servers.is_empty() && self.derp_region != 0 {
            return Err("`derp_region` conflicts with `derp_servers`".into());
        }
        if !self.derp_servers.is_empty() {
            if !self.derp_map_url.is_empty() {
                return Err("`derp_map_url` conflicts with `derp_servers`".into());
            }
            if self.http_client.is_some() {
                return Err("`http_client` conflicts with `derp_servers`".into());
            }
            for server in &self.derp_servers {
                if server.server.is_empty() {
                    return Err("missing `server` in `derp_servers`".into());
                }
            }
            return Ok(());
        }
        if self.derp_region > 0 {
            return Ok(());
        }
        Err("one of `derp_region` or `derp_servers` is required".into())
    }
}

/// `option/tailcat.go` TailcatUser: allowlisted client node
/// key with an optional display name (route `user`).
#[derive(Debug, Clone, Default)]
pub struct TailcatUser {
    pub name: String,
    pub public_key: String,
}

/// `option/tailcat.go` TailcatInboundOptions. Keys are
/// base64-std 32-byte Curve25519 keys; empty `users` admits
/// any client that can reach the DERP region.
#[derive(Debug, Clone, Default)]
pub struct TailcatInboundOptions {
    pub private_key: String,
    pub pre_shared_key: String,
    pub users: Vec<TailcatUser>,
    pub derp: TailcatDerpOptions,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: DialerOptions,
}

/// `option/tailcat.go` TailcatOutboundOptions. Empty
/// `private_key` generates a process-lifetime key at
/// construction (official NewTailcatOutbound).
#[derive(Debug, Clone, Default)]
pub struct TailcatOutboundOptions {
    pub private_key: String,
    pub server_public_key: String,
    pub server_disco_key: String,
    pub pre_shared_key: String,
    pub derp: TailcatDerpOptions,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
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

/// Strict UUID (hyphenated or 32 hex digits), as gofrs/uuid FromString
/// accepts in protocol/tuic/outbound.go.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if !hex.is_ascii() || hex.len() != 32 || (s.contains('-') && s.len() != 36) {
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
