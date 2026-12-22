//! Inbound options (official: `option/inbound.go` ListenOptions,
//! `option/simple.go` socks/http/mixed, `option/direct.go`,
//! `option/shadowsocks.go`, `option/vless.go`, `option/vmess.go`,
//! `option/trojan.go`, `option/anytls.go`, `option/shadowtls.go`,
//! `option/naive.go`, `option/hysteria.go`, `option/hysteria2.go`,
//! `option/tuic.go`, `option/snell.go`, `option/redir.go`,
//! `option/cloudflared.go`, `option/tailcat.go`, `option/tls.go`
//! InboundTLSOptions. The SBR `ebpf` inbound was removed
//! 2026-12-20 by user decision (see the parse branch).
//!
//! Legacy inbound sniff fields are rejected with the official
//! message (sniffing is a route rule action since 1.11, removed
//! from inbounds in 1.13). Listen fields without a runtime
//! (bind_interface/routing_mark/reuse_addr/netns/tcp_fast_open/
//! tcp_multi_path/udp_fragment/keep-alive tuning) error explicitly
//! when set to a non-default value, listing all of them.

use crate::*;
use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub struct Inbound {
    pub tag: String,
    pub kind: InboundKind,
}

impl Inbound {
    pub fn type_name(&self) -> &'static str {
        self.kind.type_name()
    }
    pub fn listen(&self) -> Option<&ListenOptions> {
        self.kind.listen()
    }
}

/// `option/inbound.go` ListenOptions (runtime-supported subset;
/// the rest is validated and errors when set, see parse_listen).
#[derive(Debug, Clone, Default)]
pub struct ListenOptions {
    pub listen: Option<String>,
    pub listen_port: u16,
    /// UDPTimeoutCompat normalized to a Go duration string;
    /// None = 5m default (constant/timeout.go UDPTimeout).
    pub udp_timeout: Option<String>,
    /// Inbound detour tag (route/route.go InboundDetour): the
    /// accepted connection is injected into that inbound.
    pub detour: Option<String>,
    pub dialer: platform::DialerOptions,
    /// option/inbound.go tcp_keep_alive_count (IN-03), mirrored
    /// from dialer for explicitness.
    pub tcp_keep_alive_count: Option<i32>,
    /// option/inbound.go udp_gso (IN-03): single-datagram writes
    /// are wire-identical, so this is a documented no-op.
    pub udp_gso: Option<bool>,
    pub proxy_protocol: bool,
    pub proxy_protocol_accept_no_header: bool,
}

impl ListenOptions {
    pub fn udp_timeout_duration(&self) -> std::time::Duration {
        self.udp_timeout
            .as_deref()
            .and_then(parse_duration)
            .unwrap_or(std::time::Duration::from_secs(300))
    }
    /// TCP bind address; official listener_tcp.go defaults the
    /// listen IP to 127.0.0.1 when unset.
    pub fn tcp_bind(&self) -> (String, u16) {
        (
            self.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
            self.listen_port,
        )
    }
    /// UDP bind address; official listener_udp.go defaults the
    /// listen IP to 127.0.0.1 when unset (IN-13), same as TCP.
    pub fn udp_bind(&self) -> (String, u16) {
        (
            self.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
            self.listen_port,
        )
    }
    /// SocketAddr form (IN-14: IPv6 listen addresses need
    /// brackets in string form; never format host:port).
    pub fn tcp_socket_addr(&self) -> std::net::SocketAddr {
        let (host, port) = self.tcp_bind();
        socket_addr_of(&host, port)
    }
    pub fn udp_socket_addr(&self) -> std::net::SocketAddr {
        let (host, port) = self.udp_bind();
        socket_addr_of(&host, port)
    }
}

pub(crate) fn socket_addr_of(host: &str, port: u16) -> std::net::SocketAddr {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, port),
        // parse_listen validates the listen IP; this fallback
        // only covers programmatically built options.
        Err(_) => std::net::SocketAddr::from(([127, 0, 0, 1], port)),
    }
}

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

pub(crate) fn parse_listen(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<ListenOptions, ConfigError> {
    // option/inbound.go UnmarshalJSONContext legacy rejection.
    if get_bool(obj, "sniff")
        || get_bool(obj, "sniff_override_destination")
        || obj.get("sniff_timeout").is_some_and(|v| !v.is_null())
        || get_str(obj, "domain_strategy").is_some_and(|s| !s.is_empty())
        || get_bool(obj, "udp_disable_domain_unmapping")
    {
        return Err(invalid(
            "legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/en/docs/migration/#migrate-legacy-inbound-fields-to-rule-actions",
        ));
    }
    let listen = get_str(obj, "listen").filter(|s| !s.is_empty());
    if let Some(addr) = &listen {
        if addr.parse::<std::net::IpAddr>().is_err() {
            return Err(invalid(format!("{what}: invalid listen address: {addr}")));
        }
    }
    // Negative udp_timeout decodes upstream and means default.
    let udp_timeout = match obj.get("udp_timeout") {
        None => None,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(secs) if secs >= 0 => Some(format!("{secs}s")),
            Some(_) => None,
            _ => return Err(invalid(format!("{what}: invalid udp_timeout"))),
        },
        Some(Value::String(v)) if parse_duration(v).is_some() => {
            if v.starts_with('-') {
                None
            } else {
                Some(v.clone())
            }
        }
        Some(_) => return Err(invalid(format!("{what}: invalid udp_timeout"))),
    };
    let mut dialer = parse_dialer_options(obj, what)?;
    // ListenOptions has no dialer-only fields; unknown-field
    // ignoring (GEN-01) means they must not take effect here.
    dialer.connect_timeout = None;
    dialer.protect_path = None;
    dialer.inet4_bind_address = None;
    dialer.inet6_bind_address = None;
    dialer.bind_address_no_port = false;
    dialer.network_strategy = None;
    dialer.network_type.clear();
    dialer.fallback_network_type.clear();
    dialer.fallback_delay = None;
    Ok(ListenOptions {
        listen,
        listen_port: get_u16(obj, "listen_port").unwrap_or(0),
        udp_timeout,
        detour: get_str(obj, "detour").filter(|s| !s.is_empty()),
        tcp_keep_alive_count: dialer.tcp_keep_alive_count,
        udp_gso: dialer.udp_gso,
        dialer,
        proxy_protocol: get_bool(obj, "proxy_protocol"),
        proxy_protocol_accept_no_header: get_bool(obj, "proxy_protocol_accept_no_header"),
    })
}

/// `option/tls.go` InboundTLSOptions (kernel_tx/rx stored and
/// honored by the transport kTLS data plane on TCP inbounds;
/// ech (server ECH decryption), reality,
/// certificate_provider and legacy acme are implemented in
/// the transport/engine layers).
#[derive(Debug, Clone, Default)]
pub struct InboundTlsOptions {
    pub enabled: bool,
    pub server_name: Option<String>,
    /// option/tls.go insecure: stored; official std server
    /// does not use it for inbound (IN-34).
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub min_version: String,
    pub max_version: String,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    pub key: Vec<String>,
    pub key_path: String,
    /// "", "no", "request", "require-any", "verify-if-given",
    /// "require-and-verify" (option/tls.go ClientAuthType).
    pub client_authentication: String,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: Vec<String>,
    pub handshake_timeout: Option<String>,
    pub server_names: Vec<String>,
    pub reject_unknown_sni: bool,
    pub cipher_suites: Vec<String>,
    pub curve_preferences: Vec<String>,
    pub client_certificate_sha256: Vec<String>,
    pub client_certificate_public_key_sha256: Vec<String>,
    pub reality: Option<InboundRealityOptions>,
    pub ech_enabled: bool,
    pub ech_key: Vec<String>,
    pub ech_key_path: String,
    /// option/tls.go CertificateProvider (tag or inline).
    /// option/tls.go kernel_tx/kernel_rx (Linux kTLS).
    pub kernel_tx: bool,
    pub kernel_rx: bool,
    pub certificate_provider: Option<CertificateProviderRef>,
    /// Legacy option/tls.go ACME (option/tls_acme.go); None
    /// when absent or domain empty (std_server.go).
    pub acme: Option<Box<CertificateProvider>>,
}

#[derive(Debug, Clone, Default)]
pub struct InboundRealityOptions {
    pub enabled: bool,
    pub handshake_server: String,
    pub handshake_server_port: u16,
    /// Handshake DialerOptions (option/tls.go RealityHandshake).
    pub handshake_dialer: platform::DialerOptions,
    pub private_key: String,
    pub short_id: Vec<String>,
    pub max_time_difference: Option<String>,
}

pub(crate) fn parse_inbound_tls(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<InboundTlsOptions>, ConfigError> {
    let Some(tls) = obj.get("tls").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let tls = obj_of(tls, &format!("{what}.tls"))?;
    check_keys(
        tls,
        &[
            "enabled",
            "server_name",
            "insecure",
            "alpn",
            "min_version",
            "max_version",
            "cipher_suites",
            "curve_preferences",
            "certificate",
            "certificate_path",
            "client_authentication",
            "client_certificate",
            "client_certificate_path",
            "client_certificate_sha256",
            "client_certificate_public_key_sha256",
            "key",
            "key_path",
            "kernel_tx",
            "kernel_rx",
            "handshake_timeout",
            "certificate_provider",
            "acme",
            "ech",
            "reality",
            "server_names",
            "reject_unknown_sni",
        ],
        &format!("{what}.tls"),
    )?;
    // cipher_suites/curve_preferences/client pins are enforced
    // in transport::tls_server_config; kernel_tx/kernel_rx
    // are stored and honored (or explicitly rejected per
    // combination) in transport::ech_server/ktls.
    let min_version = get_str(tls, "min_version").unwrap_or_default();
    let max_version = get_str(tls, "max_version").unwrap_or_default();
    for (name, value) in [("min_version", &min_version), ("max_version", &max_version)] {
        if !matches!(value.as_str(), "" | "1.0" | "1.1" | "1.2" | "1.3") {
            return Err(invalid(format!("{what}.tls: unknown {name}: {value}")));
        }
    }
    let client_authentication = get_str(tls, "client_authentication").unwrap_or_default();
    if !matches!(
        client_authentication.as_str(),
        "" | "no" | "request" | "require-any" | "verify-if-given" | "require-and-verify"
    ) {
        return Err(invalid(format!(
            "{what}.tls: unknown client_authentication: {client_authentication}"
        )));
    }
    let handshake_timeout = get_str(tls, "handshake_timeout");
    if let Some(v) = &handshake_timeout {
        if parse_duration(v).is_none() {
            return Err(invalid(format!(
                "{what}.tls: invalid handshake_timeout: {v}"
            )));
        }
    }
    let reality = match tls.get("reality") {
        Some(v) if !v.is_null() => {
            let reality = obj_of(v, &format!("{what}.tls.reality"))?;
            check_keys(
                reality,
                &[
                    "enabled",
                    "handshake",
                    "private_key",
                    "short_id",
                    "max_time_difference",
                ],
                &format!("{what}.tls.reality"),
            )?;
            let handshake = reality
                .get("handshake")
                .and_then(|h| h.as_object())
                .cloned()
                .unwrap_or_default();
            let handshake_dialer = parse_dialer_options(&handshake, what)?;
            if get_str(&handshake, "detour").is_some_and(|v| !v.is_empty())
                || handshake.contains_key("domain_resolver")
            {
                return Err(invalid(format!(
                    "{what}.tls.reality.handshake: unimplemented fields: detour/domain_resolver"
                )));
            }
            Some(InboundRealityOptions {
                enabled: get_bool(reality, "enabled"),
                handshake_server: get_str(&handshake, "server").unwrap_or_default(),
                handshake_server_port: get_u16(&handshake, "server_port").unwrap_or(0),
                handshake_dialer,
                private_key: get_str(reality, "private_key").unwrap_or_default(),
                short_id: get_str_list(reality, "short_id"),
                max_time_difference: get_str(reality, "max_time_difference"),
            })
        }
        _ => None,
    };
    // InboundECHOptions (option/tls.go): enabled + key/key_path
    // ("ECH KEYS" PEM, common/tls/ech.go parseECHServerConfig;
    // missing keys error there, mirrored in transport).
    let (ech_enabled, ech_key, ech_key_path) = match tls.get("ech") {
        Some(v) if !v.is_null() => {
            let ech = obj_of(v, &format!("{what}.tls.ech"))?;
            // pq_signature_schemes_enabled /
            // dynamic_record_sizing_disabled are deprecated
            // upstream and accepted/ignored (IN-34).
            check_keys(
                ech,
                &[
                    "enabled",
                    "key",
                    "key_path",
                    "pq_signature_schemes_enabled",
                    "dynamic_record_sizing_disabled",
                ],
                &format!("{what}.tls.ech"),
            )?;
            (
                get_bool(ech, "enabled"),
                get_str_list(ech, "key"),
                get_str(ech, "key_path").unwrap_or_default(),
            )
        }
        _ => (false, Vec::new(), String::new()),
    };
    // REALITY server implemented in transport::tls13
    // (reality_accept); official rejects cert/acme/client-auth
    // combinations (common/tls/reality_server.go).
    if reality.as_ref().is_some_and(|r| r.enabled) {
        let reality = reality.as_ref().unwrap();
        if reality.private_key.is_empty() {
            return Err(invalid(format!("{what}.tls.reality: missing private_key")));
        }
        if reality.handshake_server.is_empty() {
            return Err(invalid(format!(
                "{what}.tls.reality: missing handshake server"
            )));
        }
    }
    let certificate_provider = match tls.get("certificate_provider") {
        Some(v) if !v.is_null() => Some(crate::service::parse_certificate_provider_ref(v)?),
        _ => None,
    };
    let acme = match tls.get("acme") {
        Some(v) if !v.is_null() => crate::service::parse_legacy_acme(v)?.map(Box::new),
        _ => None,
    };
    Ok(Some(InboundTlsOptions {
        enabled: get_bool(tls, "enabled"),
        insecure: get_bool(tls, "insecure"),
        server_name: get_str(tls, "server_name").filter(|s| !s.is_empty()),
        alpn: get_str_list(tls, "alpn"),
        min_version,
        max_version,
        certificate: get_str_list(tls, "certificate"),
        certificate_path: get_str(tls, "certificate_path").unwrap_or_default(),
        key: get_str_list(tls, "key"),
        key_path: get_str(tls, "key_path").unwrap_or_default(),
        client_authentication,
        client_certificate: get_str_list(tls, "client_certificate"),
        client_certificate_path: get_str_list(tls, "client_certificate_path"),
        handshake_timeout,
        server_names: get_str_list(tls, "server_names"),
        reject_unknown_sni: get_bool(tls, "reject_unknown_sni"),
        cipher_suites: get_str_list(tls, "cipher_suites"),
        curve_preferences: get_str_list(tls, "curve_preferences"),
        client_certificate_sha256: get_str_list(tls, "client_certificate_sha256"),
        client_certificate_public_key_sha256: get_str_list(
            tls,
            "client_certificate_public_key_sha256",
        ),
        reality,
        kernel_tx: get_bool(tls, "kernel_tx"),
        kernel_rx: get_bool(tls, "kernel_rx"),
        ech_enabled,
        ech_key,
        ech_key_path,
        certificate_provider,
        acme,
    }))
}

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

fn parse_users(obj: &Map<String, Value>, what: &str) -> Result<Vec<User>, ConfigError> {
    match obj.get("users") {
        Some(u) => {
            serde_json::from_value(u.clone()).map_err(|e| invalid(format!("{what} users: {e}")))
        }
        None => Ok(Vec::new()),
    }
}

fn parse_named_users(
    obj: &Map<String, Value>,
    what: &str,
    keys: &[&str],
) -> Result<Vec<NamedUser>, ConfigError> {
    let mut out = Vec::new();
    let Some(users) = obj.get("users") else {
        return Ok(out);
    };
    let users = users
        .as_array()
        .ok_or_else(|| invalid(format!("{what} users must be an array")))?;
    for user in users {
        let user = obj_of(user, &format!("{what} user"))?;
        check_keys(user, keys, &format!("{what} user"))?;
        out.push(NamedUser {
            name: get_str(user, "name").unwrap_or_default(),
            password: get_str(user, "password").unwrap_or_default(),
            userkey: get_str(user, "userkey").unwrap_or_default(),
            uuid: get_str(user, "uuid").unwrap_or_default(),
            alter_id: user.get("alterId").and_then(Value::as_i64).unwrap_or(0),
            flow: get_str(user, "flow").unwrap_or_default(),
            psk: get_str(user, "psk").unwrap_or_default(),
        });
    }
    Ok(out)
}

fn parse_network_list(obj: &Map<String, Value>, what: &str) -> Result<Vec<String>, ConfigError> {
    let list = get_str_list(obj, "network");
    for item in &list {
        if item != "tcp" && item != "udp" {
            return Err(invalid(format!("{what}: unknown network: {item}")));
        }
    }
    Ok(list)
}

/// Inbound multiplex (option/multiplex.go
/// InboundMultiplexOptions; common/mux/router.go). Brutal
/// speeds validated with official wording; the exchange
/// stream and setsockopt live in transport::mux. Like
/// sing-mux NewService, brutal construction errors off
/// Linux.
fn parse_inbound_multiplex(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<crate::InboundMultiplexOptions, ConfigError> {
    let mut out = crate::InboundMultiplexOptions::default();
    if let Some(mux) = obj.get("multiplex") {
        let mux = obj_of(mux, &format!("{what}.multiplex"))?;
        check_keys(
            mux,
            &["enabled", "padding", "brutal"],
            &format!("{what}.multiplex"),
        )?;
        out.enabled = get_bool(mux, "enabled");
        out.padding = get_bool(mux, "padding");
        if let Some(brutal) = mux.get("brutal") {
            let brutal = obj_of(brutal, &format!("{what}.multiplex.brutal"))?;
            check_keys(
                brutal,
                &["enabled", "up_mbps", "down_mbps"],
                &format!("{what}.multiplex.brutal"),
            )?;
            out.brutal_enabled = get_bool(brutal, "enabled");
            out.brutal_up_mbps = brutal.get("up_mbps").and_then(Value::as_i64).unwrap_or(0);
            out.brutal_down_mbps = brutal.get("down_mbps").and_then(Value::as_i64).unwrap_or(0);
            if out.brutal_enabled {
                // sing-mux BrutalMinSpeedBPS = 1 Mbps in bps terms
                // (common/mux/router.go validates MbpsToBps).
                if out.brutal_up_mbps < 1 {
                    return Err(invalid("brutal: invalid upload speed"));
                }
                if out.brutal_down_mbps < 1 {
                    return Err(invalid("brutal: invalid download speed"));
                }
                #[cfg(not(target_os = "linux"))]
                return Err(invalid("TCP Brutal is only supported on Linux"));
            }
        }
    }
    Ok(out)
}

/// V2Ray transport on a server inbound (option/v2ray_transport.go):
/// modeled via the shared parser; ws/httpupgrade/grpc/http/quic
/// servers are implemented (xhttp HTTP/1.1 stream-one/stream-up/
/// packet-up).
fn parse_inbound_transport(
    obj: &Map<String, Value>,
    what: &str,
) -> Result<Option<Transport>, ConfigError> {
    match obj.get("transport") {
        None => Ok(None),
        // All transport kinds have server implementations:
        // ws/httpupgrade/grpc/http/quic/xhttp.
        Some(_) => parse_transport(obj, what),
    }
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

#[derive(Debug, Clone)]
pub enum InboundKind {
    Mixed {
        listen: ListenOptions,
        users: Vec<User>,
        /// option/simple.go HTTPMixedInboundOptions.SetSystemProxy.
        set_system_proxy: bool,
        tls: Option<InboundTlsOptions>,
        domain_resolver: Option<DomainResolver>,
    },
    Socks {
        listen: ListenOptions,
        users: Vec<User>,
        domain_resolver: Option<DomainResolver>,
    },
    Http {
        listen: ListenOptions,
        users: Vec<User>,
        /// option/simple.go HTTPInboundOptions.SetSystemProxy.
        set_system_proxy: bool,
        tls: Option<InboundTlsOptions>,
        domain_resolver: Option<DomainResolver>,
        /// option/simple.go HTTPInboundOptions.Version (default [1,2]).
        versions: Vec<i64>,
        quic: QuicOptions,
        h3_congestion_control: String,
    },
    Direct {
        listen: ListenOptions,
        network: Vec<String>,
        override_address: Option<String>,
        override_port: u16,
    },
    Shadowsocks {
        listen: ListenOptions,
        network: Vec<String>,
        method: String,
        password: String,
        users: Vec<NamedUser>,
        /// option/shadowsocks.go Managed: users are owned by an
        /// ssm-api service (adapter.ManagedSSMServer).
        managed: bool,
        destinations: Vec<SsDestination>,
        multiplex: crate::InboundMultiplexOptions,
        /// option/shadowsocks.go obfs_mode (""|http|tls) + obfs_host.
        obfs_mode: String,
        obfs_host: String,
    },
    Vless {
        listen: ListenOptions,
        users: Vec<NamedUser>,
        /// option/vless.go decryption (SBR encryption server).
        decryption: String,
        tls: Option<InboundTlsOptions>,
        transport: Option<Transport>,
        multiplex: crate::InboundMultiplexOptions,
    },
    Vmess {
        listen: ListenOptions,
        users: Vec<NamedUser>,
        tls: Option<InboundTlsOptions>,
        transport: Option<Transport>,
        multiplex: crate::InboundMultiplexOptions,
    },
    Trojan {
        listen: ListenOptions,
        users: Vec<NamedUser>,
        tls: Option<InboundTlsOptions>,
        transport: Option<Transport>,
        fallback: Option<(String, u16)>,
        fallback_for_alpn: Vec<(String, String, u16)>,
        multiplex: crate::InboundMultiplexOptions,
    },
    AnyTls {
        listen: ListenOptions,
        users: Vec<NamedUser>,
        tls: Option<InboundTlsOptions>,
        padding_scheme: Vec<String>,
        /// option/anytls.go fallback / fallback_for_alpn.
        fallback: Option<(String, u16)>,
        fallback_for_alpn: Vec<(String, String, u16)>,
    },
    ShadowTls {
        listen: ListenOptions,
        version: i64,
        password: String,
        users: Vec<NamedUser>,
        handshake: Option<(String, u16)>,
        handshake_for_server_name: Vec<(String, String, u16)>,
        strict_mode: bool,
        wildcard_sni: String,
    },
    /// option/hysteria.go HysteriaInboundOptions; rates resolved
    /// to bytes/s (up/up_mbps, down/down_mbps).
    Hysteria {
        listen: ListenOptions,
        send_bps: u64,
        receive_bps: u64,
        obfs: String,
        users: Vec<NamedUser>,
        tls: Option<InboundTlsOptions>,
        quic: QuicOptions,
    },
    Hysteria2 {
        listen: ListenOptions,
        up_mbps: i64,
        down_mbps: i64,
        obfs_type: String,
        obfs_min_packet_size: i64,
        obfs_max_packet_size: i64,
        obfs_password: String,
        users: Vec<NamedUser>,
        ignore_client_bandwidth: bool,
        tls: Option<InboundTlsOptions>,
        quic: QuicOptions,
        masquerade: Option<Masquerade>,
        bbr_profile: String,
        brutal_debug: bool,
        realm: Option<Box<Hy2Realm>>,
    },
    Tuic {
        listen: ListenOptions,
        users: Vec<NamedUser>,
        congestion_control: String,
        auth_timeout: Option<String>,
        zero_rtt_handshake: bool,
        heartbeat: Option<String>,
        tls: Option<InboundTlsOptions>,
        quic: QuicOptions,
    },
    Naive {
        listen: ListenOptions,
        users: Vec<User>,
        network: Vec<String>,
        quic_congestion_control: String,
        tls: Option<InboundTlsOptions>,
    },
    /// option/snell.go SnellInboundOptions (version 5/6).
    Snell {
        listen: ListenOptions,
        version: i64,
        psk: String,
        users: Vec<NamedUser>,
        obfs_mode: String,
        mode: String,
        multi_user_authentication: String,
    },
    /// SBR extension protocol/cns/inbound.go.
    Cns {
        listen: ListenOptions,
        key: String,
        password: String,
        flag: String,
    },
    /// option/redirect.go RedirectInboundOptions.
    Redirect {
        listen: ListenOptions,
    },
    /// option/tproxy.go TProxyInboundOptions.
    TProxy {
        listen: ListenOptions,
        network: Vec<String>,
        udp_mapping: String,
        udp_filtering: String,
        udp_nat_max: u32,
    },
    Tun(Box<TunOptions>),
    /// option/cloudflared.go CloudflaredInboundOptions.
    Cloudflared(Box<CloudflaredOptions>),
    /// Modeled/validated types whose runtime is platform- or
    /// endpoint-bound and not ported; startup errors explicitly
    /// listing every such inbound (redirect/tproxy need original
    /// destination syscalls, tailcat needs its control plane,
    /// hysteria v1 and snell servers are not ported yet).
    Unimplemented {
        type_name: String,
        reason: String,
    },
}

impl InboundKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            InboundKind::Mixed { .. } => "mixed",
            InboundKind::Socks { .. } => "socks",
            InboundKind::Http { .. } => "http",
            InboundKind::Direct { .. } => "direct",
            InboundKind::Shadowsocks { .. } => "shadowsocks",
            InboundKind::Vless { .. } => "vless",
            InboundKind::Vmess { .. } => "vmess",
            InboundKind::Trojan { .. } => "trojan",
            InboundKind::AnyTls { .. } => "anytls",
            InboundKind::ShadowTls { .. } => "shadowtls",
            InboundKind::Hysteria { .. } => "hysteria",
            InboundKind::Hysteria2 { .. } => "hysteria2",
            InboundKind::Tuic { .. } => "tuic",
            InboundKind::Naive { .. } => "naive",
            InboundKind::Snell { .. } => "snell",
            InboundKind::Cns { .. } => "cns",
            InboundKind::Redirect { .. } => "redirect",
            InboundKind::TProxy { .. } => "tproxy",
            InboundKind::Tun(_) => "tun",
            InboundKind::Cloudflared(_) => "cloudflared",
            InboundKind::Unimplemented { .. } => "unimplemented",
        }
    }
    pub fn listen(&self) -> Option<&ListenOptions> {
        match self {
            InboundKind::Mixed { listen, .. }
            | InboundKind::Socks { listen, .. }
            | InboundKind::Http { listen, .. }
            | InboundKind::Direct { listen, .. }
            | InboundKind::Shadowsocks { listen, .. }
            | InboundKind::Vless { listen, .. }
            | InboundKind::Vmess { listen, .. }
            | InboundKind::Trojan { listen, .. }
            | InboundKind::AnyTls { listen, .. }
            | InboundKind::ShadowTls { listen, .. }
            | InboundKind::Hysteria { listen, .. }
            | InboundKind::Hysteria2 { listen, .. }
            | InboundKind::Tuic { listen, .. }
            | InboundKind::Naive { listen, .. }
            | InboundKind::Snell { listen, .. }
            | InboundKind::Cns { listen, .. }
            | InboundKind::Redirect { listen }
            | InboundKind::TProxy { listen, .. } => Some(listen),
            InboundKind::Tun(_)
            | InboundKind::Cloudflared(_)
            | InboundKind::Unimplemented { .. } => None,
        }
    }
    /// Inbound TLS options where the protocol has them
    /// (option/tls.go InboundTLSOptionsContainer).
    pub fn tls(&self) -> Option<&InboundTlsOptions> {
        match self {
            InboundKind::Mixed { tls, .. }
            | InboundKind::Http { tls, .. }
            | InboundKind::Vless { tls, .. }
            | InboundKind::Vmess { tls, .. }
            | InboundKind::Trojan { tls, .. }
            | InboundKind::AnyTls { tls, .. }
            | InboundKind::Hysteria { tls, .. }
            | InboundKind::Hysteria2 { tls, .. }
            | InboundKind::Tuic { tls, .. }
            | InboundKind::Naive { tls, .. } => tls.as_ref(),
            _ => None,
        }
    }
}

/// One `option/outbound.go` DialerOptions object as embedded by
/// option/cloudflared.go (`control_dialer` / `tunnel_dialer`):
/// `detour` names an outbound, the rest are socket options.
/// `domain_resolver` / `domain_strategy` inside these objects
/// are rejected at parse time (explicit error, not modeled).
#[derive(Debug, Clone, Default)]
pub struct CloudflaredDialer {
    pub detour: Option<String>,
    pub dialer: platform::DialerOptions,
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

/// `option/tun.go` TunInboundOptions (all fields; SBR branch adds
/// `auto_redirect_disable_mark_mode`). Platform side-effect fields
/// (auto_route/strict_route/include_*/...) are modeled and validated
/// here; the runtime errors explicitly when they are set without a
/// platform implementation (see singbox-core `tun.rs`).
#[derive(Debug, Clone, Default)]
pub struct TunOptions {
    pub interface_name: Option<String>,
    pub netns: Option<String>,
    /// 0 = official default (protocol/tun/inbound.go: Android 9000,
    /// NetworkExtension 4064, otherwise 65535; host may override).
    pub mtu: u32,
    pub address: Vec<String>,
    /// "", "disabled", "native" or "hijack" (sing-tun tun.go).
    pub dns_mode: String,
    pub dns_address: Vec<String>,
    pub auto_route: bool,
    pub iproute2_table_index: i64,
    pub iproute2_rule_index: i64,
    pub auto_redirect: bool,
    /// SBR/reF1nd extension (not in official sing-box).
    pub auto_redirect_disable_mark_mode: bool,
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_reset_mark: u32,
    pub auto_redirect_nfqueue: u16,
    pub auto_redirect_iproute2_fallback_rule_index: i64,
    pub exclude_mptcp: bool,
    pub loopback_address: Vec<String>,
    pub strict_route: bool,
    pub route_address: Vec<String>,
    pub route_address_set: Vec<String>,
    pub route_exclude_address: Vec<String>,
    pub route_exclude_address_set: Vec<String>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<u32>,
    pub include_uid_range: Vec<String>,
    pub exclude_uid: Vec<u32>,
    pub exclude_uid_range: Vec<String>,
    pub include_android_user: Vec<i64>,
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
    pub include_mac_address: Vec<String>,
    pub exclude_mac_address: Vec<String>,
    /// Normalized Go duration string; a bare number means seconds
    /// (`UDPTimeoutCompat`, option/inbound.go). None = 5m default
    /// (constant/timeout.go UDPTimeout).
    pub udp_timeout: Option<String>,
    /// "", "endpoint_independent", "address_dependent" or
    /// "address_and_port_dependent" (`UDPNATBehavior`).
    pub udp_mapping: String,
    pub udp_filtering: String,
    pub udp_nat_max: u32,
    pub multi_queue: bool,
    pub platform: Option<TunPlatformOptions>,
    /// Deprecated upstream but still parsed: "", "go", "system",
    /// "gvisor" or "mixed" (sing-tun stack.go NewStack).
    pub stack: String,
}

impl TunOptions {
    /// protocol/tun/inbound.go MTU defaults: NetworkExtension
    /// 4064, Android 9000, otherwise 65535.
    pub fn effective_mtu(&self) -> u32 {
        if self.mtu > 0 {
            self.mtu
        } else if cfg!(target_os = "android") {
            9000
        } else if cfg!(any(target_os = "ios", target_os = "macos")) {
            4064
        } else {
            65535
        }
    }
    /// Stack as configured. Official built without gVisor
    /// falls back from gvisor/mixed to the default stack
    /// (protocol/tun); this kernel implements all four
    /// stacks (gvisor/mixed on the own engine / system NAT,
    /// see docs/TUN.md), so no fallback applies.
    pub fn effective_stack(&self) -> &str {
        &self.stack
    }
}

/// `option/tun_platform.go` TunPlatformOptions.
#[derive(Debug, Clone, Default)]
pub struct TunPlatformOptions {
    pub http_proxy: Option<TunHttpProxyOptions>,
}

#[derive(Debug, Clone, Default)]
pub struct TunHttpProxyOptions {
    pub enabled: bool,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub bypass_domain: Vec<String>,
    pub match_domain: Vec<String>,
}

fn keys_with(extra: &'static [&'static str]) -> Vec<&'static str> {
    let mut keys: Vec<&'static str> = vec!["type", "tag"];
    keys.extend_from_slice(LISTEN_KEYS);
    keys.extend_from_slice(extra);
    keys
}

fn server_options_of(v: &Value, what: &str) -> Result<(String, u16), ConfigError> {
    let obj = obj_of(v, what)?;
    check_keys(obj, &["server", "server_port"], what)?;
    // ServerOptions decode defaults ""/0 (OUT-06); empty
    // server disables fallback upstream.
    Ok((
        get_str(obj, "server").unwrap_or_default(),
        get_u16(obj, "server_port").unwrap_or(0),
    ))
}

fn valid_uuid(s: &str) -> bool {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// option/hysteria2.go Hysteria2Masquerade: object form or URL
/// string (file:// -> file, http(s):// -> proxy).
fn parse_masquerade(obj: &Map<String, Value>) -> Result<Option<Masquerade>, ConfigError> {
    let Some(v) = obj.get("masquerade") else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    if let Some(url) = v.as_str() {
        if url.is_empty() {
            return Ok(None);
        }
        if let Some(dir) = url.strip_prefix("file://") {
            return Ok(Some(Masquerade {
                kind: "file".into(),
                directory: dir.to_string(),
                ..Default::default()
            }));
        }
        if url.starts_with("http://") || url.starts_with("https://") {
            return Ok(Some(Masquerade {
                kind: "proxy".into(),
                url: url.to_string(),
                ..Default::default()
            }));
        }
        let scheme = url.split("://").next().unwrap_or(url);
        return Err(invalid(format!("unknown masquerade URL scheme: {scheme}")));
    }
    let m = obj_of(v, "hysteria2 inbound masquerade")?;
    check_keys(
        m,
        &[
            "type",
            "directory",
            "url",
            "rewrite_host",
            "status_code",
            "headers",
            "content",
        ],
        "hysteria2 inbound masquerade",
    )?;
    let kind = get_str(m, "type").unwrap_or_default();
    if !matches!(kind.as_str(), "file" | "proxy" | "string") {
        return Err(invalid(format!("unknown masquerade type: {kind}")));
    }
    let mut headers = Vec::new();
    if let Some(h) = m.get("headers").and_then(Value::as_object) {
        for (name, value) in h {
            match value {
                Value::String(v) => headers.push((name.clone(), v.clone())),
                Value::Array(a) => {
                    for v in a.iter().filter_map(Value::as_str) {
                        headers.push((name.clone(), v.to_string()));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(Some(Masquerade {
        kind,
        directory: get_str(m, "directory").unwrap_or_default(),
        url: get_str(m, "url").unwrap_or_default(),
        rewrite_host: get_bool(m, "rewrite_host"),
        status_code: m.get("status_code").and_then(Value::as_i64).unwrap_or(0),
        headers,
        content: get_str(m, "content").unwrap_or_default(),
    }))
}

pub(crate) fn parse_inbound(v: &Value, index: usize) -> Result<Inbound, ConfigError> {
    let obj = obj_of(v, "inbound")?;
    if let Some(t) = obj.get("type") {
        if !t.is_string() && !t.is_null() {
            return Err(invalid("inbound.type: wrong type (official decode error)"));
        }
    }
    let ty = get_str(obj, "type").ok_or_else(|| invalid("inbound missing type"))?;
    let (cleaned, problems) = crate::inout_validate::validate_inout(obj, &ty, true);
    // GEN-01: only http inbound ignores unknown fields
    // (option/simple.go custom decoder).
    let result =
        crate::with_inout_lenient_keys(ty == "http", || parse_inbound_kind(&cleaned, index));
    crate::inout_validate::merge_problems(result, problems)
}

fn parse_inbound_kind(obj: &Map<String, Value>, index: usize) -> Result<Inbound, ConfigError> {
    let ty = get_str(obj, "type").unwrap_or_default();
    let tag = tag_of(obj, index);
    let kind = match ty.as_str() {
        "mixed" => {
            check_keys(
                obj,
                &keys_with(&["users", "set_system_proxy", "domain_resolver", "tls"]),
                "mixed inbound",
            )?;
            InboundKind::Mixed {
                listen: parse_listen(obj, "mixed inbound")?,
                users: parse_users(obj, "mixed inbound")?,
                set_system_proxy: get_bool(obj, "set_system_proxy"),
                tls: parse_inbound_tls(obj, "mixed inbound")?,
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "socks" => {
            check_keys(
                obj,
                &keys_with(&["users", "domain_resolver"]),
                "socks inbound",
            )?;
            InboundKind::Socks {
                listen: parse_listen(obj, "socks inbound")?,
                users: parse_users(obj, "socks inbound")?,
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "http" => {
            check_keys(
                obj,
                &keys_with(&[
                    "users",
                    "set_system_proxy",
                    "domain_resolver",
                    "version",
                    "h3_congestion_control",
                    "tls",
                ]),
                "http inbound",
            )?;
            let mut versions: Vec<i64> = Vec::new();
            match obj.get("version") {
                Some(Value::Number(n)) => {
                    versions.push(n.as_i64().unwrap_or(0));
                }
                Some(Value::Array(a)) => {
                    for item in a {
                        versions.push(item.as_i64().unwrap_or(0));
                    }
                }
                Some(_) => return Err(invalid("http inbound: invalid version")),
                None => {}
            }
            for version in &versions {
                if ![1, 2, 3].contains(version) {
                    return Err(invalid(format!("http inbound: unknown version: {version}")));
                }
            }
            if versions.is_empty() {
                versions = vec![1, 2];
            }
            // protocol/http/inbound.go NewInbound: HTTP/3 needs
            // TLS at construct time (check must fail, not start).
            let tls = parse_inbound_tls(obj, "http inbound")?;
            if versions.contains(&3) && !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("TLS is required for HTTP/3"));
            }
            if get_bool(obj, "set_system_proxy") && !versions.contains(&1) && !versions.contains(&2)
            {
                return Err(invalid("set_system_proxy requires HTTP/1 or HTTP/2"));
            }
            let h3_congestion_control = get_str(obj, "h3_congestion_control").unwrap_or_default();
            if obj.contains_key("h3_congestion_control") {
                if !matches!(h3_congestion_control.as_str(), "new_reno" | "cubic" | "bbr") {
                    return Err(invalid(format!(
                        "http inbound: unknown h3_congestion_control: {h3_congestion_control}"
                    )));
                }
                if !versions.contains(&3) {
                    return Err(invalid("h3_congestion_control requires HTTP version 3"));
                }
            }
            let mut allowed = keys_with(&[]);
            allowed.extend_from_slice(QUIC_KEYS);
            let _ = allowed;
            InboundKind::Http {
                listen: parse_listen(obj, "http inbound")?,
                users: parse_users(obj, "http inbound")?,
                set_system_proxy: get_bool(obj, "set_system_proxy"),
                tls,
                domain_resolver: opt_resolver(obj)?,
                versions,
                quic: parse_quic(obj, "http inbound")?,
                h3_congestion_control,
            }
        }
        "direct" => {
            check_keys(
                obj,
                &keys_with(&["network", "override_address", "override_port"]),
                "direct inbound",
            )?;
            InboundKind::Direct {
                listen: parse_listen(obj, "direct inbound")?,
                network: parse_network_list(obj, "direct inbound")?,
                override_address: get_str(obj, "override_address").filter(|s| !s.is_empty()),
                override_port: get_u16(obj, "override_port").unwrap_or(0),
            }
        }
        "shadowsocks" => {
            check_keys(
                obj,
                &keys_with(&[
                    "network",
                    "method",
                    "password",
                    "users",
                    "destinations",
                    "multiplex",
                    "managed",
                    "obfs_mode",
                    "obfs_host",
                ]),
                "shadowsocks inbound",
            )?;
            let multiplex = parse_inbound_multiplex(obj, "shadowsocks inbound")?;
            let mut destinations = Vec::new();
            if let Some(list) = obj.get("destinations") {
                let list = list
                    .as_array()
                    .ok_or_else(|| invalid("shadowsocks inbound destinations must be an array"))?;
                for item in list {
                    let item = obj_of(item, "shadowsocks destination")?;
                    check_keys(
                        item,
                        &["name", "password", "server", "server_port"],
                        "shadowsocks destination",
                    )?;
                    destinations.push(SsDestination {
                        name: get_str(item, "name").unwrap_or_default(),
                        password: get_str(item, "password").unwrap_or_default(),
                        server: get_str(item, "server").unwrap_or_default(),
                        server_port: item.get("server_port").and_then(Value::as_u64).unwrap_or(0)
                            as u16,
                    });
                }
            }
            // protocol/shadowsocks/inbound.go NewInbound checks.
            let has_users = obj
                .get("users")
                .is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty()));
            if has_users && !destinations.is_empty() {
                return Err(invalid(
                    "users and destinations options must not be combined",
                ));
            }
            if get_bool(obj, "managed") && (has_users || !destinations.is_empty()) {
                return Err(invalid(
                    "users and destinations options are not supported in managed servers",
                ));
            }
            let method = get_str(obj, "method")
                .ok_or_else(|| invalid("shadowsocks inbound missing method"))?;
            // option/shadowsocks.go ShadowsocksInboundOptions enum.
            if !matches!(
                method.as_str(),
                "none"
                    | "aes-128-gcm"
                    | "aes-192-gcm"
                    | "aes-256-gcm"
                    | "chacha20-ietf-poly1305"
                    | "xchacha20-ietf-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305"
            ) {
                return Err(invalid(format!(
                    "shadowsocks inbound: unknown method: {method}"
                )));
            }
            let obfs_mode = get_str(obj, "obfs_mode").unwrap_or_default();
            if !matches!(obfs_mode.as_str(), "" | "http" | "tls") {
                return Err(invalid(format!(
                    "shadowsocks: unsupported obfs mode: {obfs_mode}"
                )));
            }
            InboundKind::Shadowsocks {
                listen: parse_listen(obj, "shadowsocks inbound")?,
                network: parse_network_list(obj, "shadowsocks inbound")?,
                method,
                password: get_str(obj, "password").unwrap_or_default(),
                users: parse_named_users(obj, "shadowsocks inbound", &["name", "password"])?,
                managed: get_bool(obj, "managed"),
                destinations,
                multiplex,
                obfs_mode,
                obfs_host: get_str(obj, "obfs_host").unwrap_or_default(),
            }
        }
        "vless" => {
            check_keys(
                obj,
                &keys_with(&["users", "decryption", "tls", "multiplex", "transport"]),
                "vless inbound",
            )?;
            let multiplex = parse_inbound_multiplex(obj, "vless inbound")?;
            let users = parse_named_users(obj, "vless inbound", &["name", "uuid", "flow"])?;
            for user in &users {
                if user.uuid.is_empty() {
                    return Err(invalid("vless inbound: user missing uuid"));
                }
                if !matches!(user.flow.as_str(), "" | "xtls-rprx-vision") {
                    return Err(invalid(format!(
                        "vless inbound: unknown flow: {}",
                        user.flow
                    )));
                }
            }
            // SBR extension decryption (mlkem768x25519plus
            // server) is parsed/validated by proto when the
            // inbound starts; keep the raw string here (mirrors
            // outbound encryption).
            let decryption = get_str(obj, "decryption").unwrap_or_default();
            InboundKind::Vless {
                listen: parse_listen(obj, "vless inbound")?,
                users,
                decryption,
                tls: parse_inbound_tls(obj, "vless inbound")?,
                transport: parse_inbound_transport(obj, "vless inbound")?,
                multiplex,
            }
        }
        "vmess" => {
            check_keys(
                obj,
                &keys_with(&["users", "tls", "multiplex", "transport"]),
                "vmess inbound",
            )?;
            let multiplex = parse_inbound_multiplex(obj, "vmess inbound")?;
            let users = parse_named_users(obj, "vmess inbound", &["name", "uuid", "alterId"])?;
            for user in &users {
                if user.uuid.is_empty() {
                    return Err(invalid("vmess inbound: user missing uuid"));
                }
            }
            InboundKind::Vmess {
                listen: parse_listen(obj, "vmess inbound")?,
                users,
                tls: parse_inbound_tls(obj, "vmess inbound")?,
                transport: parse_inbound_transport(obj, "vmess inbound")?,
                multiplex,
            }
        }
        "trojan" => {
            check_keys(
                obj,
                &keys_with(&[
                    "users",
                    "tls",
                    "fallback",
                    "fallback_for_alpn",
                    "multiplex",
                    "transport",
                ]),
                "trojan inbound",
            )?;
            let multiplex = parse_inbound_multiplex(obj, "trojan inbound")?;
            let fallback = match obj.get("fallback") {
                Some(v) if !v.is_null() => {
                    let (server, port) = server_options_of(v, "trojan inbound fallback")?;
                    (!server.is_empty()).then_some((server, port))
                }
                _ => None,
            };
            let mut fallback_for_alpn = Vec::new();
            if let Some(map) = obj.get("fallback_for_alpn") {
                let map = obj_of(map, "trojan inbound fallback_for_alpn")?;
                for (alpn, v) in map {
                    let (server, port) = server_options_of(v, "trojan inbound fallback_for_alpn")?;
                    fallback_for_alpn.push((alpn.clone(), server, port));
                }
            }
            InboundKind::Trojan {
                listen: parse_listen(obj, "trojan inbound")?,
                users: parse_named_users(obj, "trojan inbound", &["name", "password"])?,
                tls: parse_inbound_tls(obj, "trojan inbound")?,
                transport: parse_inbound_transport(obj, "trojan inbound")?,
                fallback,
                fallback_for_alpn,
                multiplex,
            }
        }
        "anytls" => {
            check_keys(
                obj,
                &keys_with(&[
                    "users",
                    "tls",
                    "padding_scheme",
                    "fallback",
                    "fallback_for_alpn",
                ]),
                "anytls inbound",
            )?;
            let tls = parse_inbound_tls(obj, "anytls inbound")?;
            let fallback = match obj.get("fallback") {
                Some(v) if !v.is_null() => {
                    let (server, port) = server_options_of(v, "anytls inbound fallback")?;
                    (!server.is_empty()).then_some((server, port))
                }
                _ => None,
            };
            let mut fallback_for_alpn = Vec::new();
            if let Some(map) = obj.get("fallback_for_alpn") {
                let map = obj_of(map, "anytls inbound fallback_for_alpn")?;
                for (alpn, v) in map {
                    let (server, port) = server_options_of(v, "anytls inbound fallback_for_alpn")?;
                    fallback_for_alpn.push((alpn.clone(), server, port));
                }
            }
            if !fallback_for_alpn.is_empty() && !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("fallback for ALPN is not supported without TLS"));
            }
            InboundKind::AnyTls {
                listen: parse_listen(obj, "anytls inbound")?,
                users: parse_named_users(obj, "anytls inbound", &["name", "password"])?,
                tls,
                padding_scheme: get_str_list(obj, "padding_scheme"),
                fallback,
                fallback_for_alpn,
            }
        }
        "shadowtls" => {
            check_keys(
                obj,
                &keys_with(&[
                    "version",
                    "password",
                    "users",
                    "handshake",
                    "handshake_for_server_name",
                    "strict_mode",
                    "wildcard_sni",
                ]),
                "shadowtls inbound",
            )?;
            let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
            if ![0, 1, 2, 3].contains(&version) {
                return Err(invalid(format!(
                    "shadowtls inbound: unknown version: {version}"
                )));
            }
            let handshake = match obj.get("handshake") {
                Some(v) if !v.is_null() => {
                    let hs = obj_of(v, "shadowtls inbound handshake")?;
                    // ShadowTLSHandshakeOptions = ServerOptions +
                    // DialerOptions; dialer fields error if set.
                    let mut allowed: Vec<&str> = vec!["server", "server_port"];
                    allowed.extend_from_slice(DIALER_KEYS);
                    check_keys(hs, &allowed, "shadowtls inbound handshake")?;
                    collect_unimpl(
                        hs,
                        "shadowtls inbound handshake",
                        &["detour", "domain_resolver", "domain_strategy"],
                    )?;
                    Some((
                        get_str(hs, "server")
                            .ok_or_else(|| invalid("shadowtls inbound handshake missing server"))?,
                        get_u16(hs, "server_port").unwrap_or(443),
                    ))
                }
                _ => None,
            };
            let mut handshake_for_server_name = Vec::new();
            if let Some(map) = obj.get("handshake_for_server_name") {
                let map = obj_of(map, "shadowtls inbound handshake_for_server_name")?;
                for (name, v) in map {
                    let hs = obj_of(v, "shadowtls inbound handshake_for_server_name")?;
                    let mut allowed: Vec<&str> = vec!["server", "server_port"];
                    allowed.extend_from_slice(DIALER_KEYS);
                    check_keys(hs, &allowed, "shadowtls inbound handshake")?;
                    collect_unimpl(
                        hs,
                        "shadowtls inbound handshake",
                        &["detour", "domain_resolver", "domain_strategy"],
                    )?;
                    handshake_for_server_name.push((
                        name.clone(),
                        get_str(hs, "server")
                            .ok_or_else(|| invalid("shadowtls inbound handshake missing server"))?,
                        get_u16(hs, "server_port").unwrap_or(443),
                    ));
                }
            }
            let wildcard_sni = get_str(obj, "wildcard_sni").unwrap_or_default();
            if !matches!(wildcard_sni.as_str(), "" | "off" | "authed" | "all") {
                return Err(invalid(format!(
                    "shadowtls inbound: unknown wildcard_sni: {wildcard_sni}"
                )));
            }
            InboundKind::ShadowTls {
                listen: parse_listen(obj, "shadowtls inbound")?,
                version,
                password: get_str(obj, "password").unwrap_or_default(),
                users: parse_named_users(obj, "shadowtls inbound", &["name", "password"])?,
                handshake,
                handshake_for_server_name,
                strict_mode: get_bool(obj, "strict_mode"),
                wildcard_sni,
            }
        }
        "hysteria2" => {
            let mut allowed = keys_with(&[
                "up_mbps",
                "down_mbps",
                "obfs",
                "users",
                "ignore_client_bandwidth",
                "tls",
                "masquerade",
                "bbr_profile",
                "brutal_debug",
                "realm",
            ]);
            allowed.extend_from_slice(QUIC_KEYS);
            check_keys(obj, &allowed, "hysteria2 inbound")?;
            // brutal_debug enables the brutal sender debug
            // log; the server sender switches to Brutal
            // per-connection after auth (quic_server).
            let realm = parse_hy2_realm(obj, "hysteria2 inbound")?;
            if let Some(realm) = &realm {
                realm.validate("hysteria2 inbound")?;
                // protocol/hysteria2/inbound.go ip_version vs
                // listen address conflict.
                if realm.ip_version != 0 {
                    if let Some(listen) = get_str(obj, "listen") {
                        if let Ok(addr) = listen.parse::<std::net::IpAddr>() {
                            if realm.ip_version == 6 && addr.is_ipv4() {
                                return Err(invalid(format!(
                                    "realm.ip_version 6 conflicts with listen address {addr}"
                                )));
                            }
                            if realm.ip_version == 4 && addr.is_ipv6() && !addr.is_unspecified() {
                                return Err(invalid(format!(
                                    "realm.ip_version 4 conflicts with listen address {addr}"
                                )));
                            }
                        }
                    }
                }
            }
            let (mut obfs_type, mut obfs_password) = (String::new(), String::new());
            let (mut obfs_min_packet_size, mut obfs_max_packet_size) = (0i64, 0i64);
            if let Some(obfs) = obj.get("obfs") {
                let obfs = obj_of(obfs, "hysteria2 inbound obfs")?;
                check_keys(
                    obfs,
                    &["type", "password", "min_packet_size", "max_packet_size"],
                    "hysteria2 inbound obfs",
                )?;
                obfs_type = get_str(obfs, "type").unwrap_or_default();
                obfs_password = get_str(obfs, "password").unwrap_or_default();
                if !matches!(obfs_type.as_str(), "" | "salamander" | "gecko") {
                    return Err(invalid(format!(
                        "hysteria2 inbound: unknown obfs type: {obfs_type}"
                    )));
                }
                obfs_min_packet_size = obfs
                    .get("min_packet_size")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                obfs_max_packet_size = obfs
                    .get("max_packet_size")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if !obfs_type.is_empty() && obfs_password.is_empty() {
                    return Err(invalid("hysteria2 inbound: obfs password is required"));
                }
            }
            let masquerade = parse_masquerade(obj)?;
            let bbr_profile = get_str(obj, "bbr_profile").unwrap_or_default();
            // transport::bbr_profile sender parameterized by
            // the congestion_meta2 profile values.
            match bbr_profile.as_str() {
                "" | "standard" | "conservative" | "aggressive" => {}
                _ => {
                    return Err(invalid(format!("unsupported BBR profile: {bbr_profile}")));
                }
            }
            InboundKind::Hysteria2 {
                listen: parse_listen(obj, "hysteria2 inbound")?,
                up_mbps: obj.get("up_mbps").and_then(Value::as_i64).unwrap_or(0),
                down_mbps: obj.get("down_mbps").and_then(Value::as_i64).unwrap_or(0),
                obfs_type,
                obfs_min_packet_size,
                obfs_max_packet_size,
                obfs_password,
                users: parse_named_users(obj, "hysteria2 inbound", &["name", "password"])?,
                ignore_client_bandwidth: get_bool(obj, "ignore_client_bandwidth"),
                tls: parse_inbound_tls(obj, "hysteria2 inbound")?,
                quic: parse_quic(obj, "hysteria2 inbound")?,
                masquerade,
                bbr_profile,
                brutal_debug: get_bool(obj, "brutal_debug"),
                realm: realm.map(Box::new),
            }
        }
        "tuic" => {
            let mut allowed = keys_with(&[
                "users",
                "congestion_control",
                "auth_timeout",
                "zero_rtt_handshake",
                "heartbeat",
                "tls",
            ]);
            allowed.extend_from_slice(QUIC_KEYS);
            check_keys(obj, &allowed, "tuic inbound")?;
            let congestion_control = get_str(obj, "congestion_control").unwrap_or_default();
            if !matches!(
                congestion_control.as_str(),
                "" | "cubic" | "new_reno" | "bbr"
            ) {
                return Err(invalid(format!(
                    "tuic inbound: unknown congestion_control: {congestion_control}"
                )));
            }
            let users = parse_named_users(obj, "tuic inbound", &["name", "uuid", "password"])?;
            for (i, user) in users.iter().enumerate() {
                if user.uuid.is_empty() {
                    return Err(invalid(format!("missing uuid for user {i}")));
                }
                if !valid_uuid(&user.uuid) {
                    return Err(invalid(format!("invalid uuid for user {i}")));
                }
            }
            InboundKind::Tuic {
                listen: parse_listen(obj, "tuic inbound")?,
                users,
                congestion_control,
                auth_timeout: get_str(obj, "auth_timeout"),
                zero_rtt_handshake: get_bool(obj, "zero_rtt_handshake"),
                heartbeat: get_str(obj, "heartbeat"),
                tls: parse_inbound_tls(obj, "tuic inbound")?,
                quic: parse_quic(obj, "tuic inbound")?,
            }
        }
        "naive" => {
            check_keys(
                obj,
                &keys_with(&["users", "network", "quic_congestion_control", "tls"]),
                "naive inbound",
            )?;
            let quic_congestion_control =
                get_str(obj, "quic_congestion_control").unwrap_or_default();
            if !matches!(
                quic_congestion_control.as_str(),
                "" | "bbr" | "cubic" | "reno"
            ) {
                return Err(invalid(format!(
                    "naive inbound: unknown quic_congestion_control: {quic_congestion_control}"
                )));
            }
            let users = parse_users(obj, "naive inbound")?;
            let network = parse_network_list(obj, "naive inbound")?;
            let tls = parse_inbound_tls(obj, "naive inbound")?;
            // protocol/naive/inbound.go NewInbound: UDP in the
            // network list (empty = tcp+udp, NetworkList.Build)
            // requires TLS for the QUIC server, checked before
            // missing users.
            if (network.is_empty() || network.iter().any(|n| n == "udp"))
                && !tls.as_ref().is_some_and(|t| t.enabled)
            {
                return Err(invalid("TLS is required for QUIC server"));
            }
            if users.is_empty() {
                return Err(invalid("missing users"));
            }
            InboundKind::Naive {
                listen: parse_listen(obj, "naive inbound")?,
                users,
                network,
                quic_congestion_control,
                tls,
            }
        }
        "tun" => InboundKind::Tun(Box::new(parse_tun(obj)?)),
        // Modeled/validated, runtime not ported (explicit at start).
        "redirect" => {
            check_keys(obj, &keys_with(&[]), "redirect inbound")?;
            InboundKind::Redirect {
                listen: parse_listen(obj, "redirect inbound")?,
            }
        }
        "tproxy" => {
            check_keys(
                obj,
                &keys_with(&["network", "udp_mapping", "udp_filtering", "udp_nat_max"]),
                "tproxy inbound",
            )?;
            InboundKind::TProxy {
                listen: parse_listen(obj, "tproxy inbound")?,
                network: parse_network_list(obj, "tproxy inbound")?,
                udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
                udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
                udp_nat_max: obj.get("udp_nat_max").and_then(Value::as_u64).unwrap_or(0) as u32,
            }
        }
        "hysteria" => {
            let mut allowed = keys_with(&[
                "up",
                "up_mbps",
                "down",
                "down_mbps",
                "obfs",
                "users",
                "recv_window_conn",
                "recv_window_client",
                "max_conn_client",
                "disable_mtu_discovery",
                "tls",
            ]);
            allowed.extend_from_slice(QUIC_KEYS);
            check_keys(obj, &allowed, "hysteria inbound")?;
            // protocol/hysteria/inbound.go: up/down win over
            // up_mbps/down_mbps; user auth_str wins over auth
            // (base64 []byte); missing speeds error in
            // sing-quic hysteria.NewService.
            let rate = |field: &str, mbps_field: &str| -> Result<u64, ConfigError> {
                // protocol/hysteria/inbound.go: up/down win only
                // when > 0; an explicit 0 falls back to *_mbps.
                if let Some(v) = obj.get(field) {
                    let parsed = crate::parse_network_bytes(v)
                        .ok_or_else(|| invalid(format!("hysteria inbound: invalid {field}")))?;
                    if parsed > 0 {
                        return Ok(parsed);
                    }
                }
                let mbps = obj.get(mbps_field).and_then(Value::as_i64).unwrap_or(0);
                if mbps < 0 {
                    return Err(invalid(format!(
                        "hysteria inbound: {mbps_field} must not be negative"
                    )));
                }
                Ok(mbps as u64 * 125_000)
            };
            let send_bps = rate("up", "up_mbps")?;
            let receive_bps = rate("down", "down_mbps")?;
            if send_bps == 0 {
                return Err(invalid("missing upload speed configuration"));
            }
            if receive_bps == 0 {
                return Err(invalid("missing download speed configuration"));
            }
            let mut users = Vec::new();
            if let Some(list) = obj.get("users") {
                let list = list
                    .as_array()
                    .ok_or_else(|| invalid("hysteria inbound users must be an array"))?;
                for user in list {
                    let user = obj_of(user, "hysteria inbound user")?;
                    check_keys(user, &["name", "auth", "auth_str"], "hysteria inbound user")?;
                    let password = match get_str(user, "auth_str").filter(|a| !a.is_empty()) {
                        Some(a) => a,
                        None => match get_str(user, "auth") {
                            Some(encoded) => crate::base64_decode_flexible(&encoded)
                                .map(|b| String::from_utf8_lossy(&b).into_owned())
                                .ok_or_else(|| invalid("hysteria inbound: invalid auth base64"))?,
                            None => String::new(),
                        },
                    };
                    users.push(NamedUser {
                        name: get_str(user, "name").unwrap_or_default(),
                        password,
                        ..Default::default()
                    });
                }
            }
            let mut quic = parse_quic(obj, "hysteria inbound")?;
            if quic.connection_receive_window.is_none() {
                quic.connection_receive_window = obj
                    .get("recv_window_conn")
                    .and_then(Value::as_u64)
                    .filter(|v| *v > 0);
            }
            if quic.stream_receive_window.is_none() {
                quic.stream_receive_window = obj
                    .get("recv_window_client")
                    .and_then(Value::as_u64)
                    .filter(|v| *v > 0);
            }
            if quic.max_concurrent_streams == 0 {
                quic.max_concurrent_streams = obj
                    .get("max_conn_client")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
            }
            if !quic.disable_path_mtu_discovery {
                quic.disable_path_mtu_discovery = get_bool(obj, "disable_mtu_discovery");
            }
            InboundKind::Hysteria {
                listen: parse_listen(obj, "hysteria inbound")?,
                send_bps,
                receive_bps,
                obfs: get_str(obj, "obfs").unwrap_or_default(),
                users,
                tls: parse_inbound_tls(obj, "hysteria inbound")?,
                quic,
            }
        }
        "snell" => {
            // option/snell.go: v5 obfs_mode, v6 mode.
            check_keys(
                obj,
                &keys_with(&[
                    "version",
                    "psk",
                    "users",
                    "obfs_mode",
                    "mode",
                    "multi_user_authentication",
                ]),
                "snell inbound",
            )?;
            let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
            if version == 0 {
                return Err(invalid("snell: missing version"));
            }
            if ![5, 6].contains(&version) {
                return Err(invalid(format!("snell: unsupported version: {version}")));
            }
            let obfs_mode = get_str(obj, "obfs_mode").unwrap_or_default();
            let mode = get_str(obj, "mode").unwrap_or_default();
            let mut bad: Vec<String> = Vec::new();
            if version == 5 {
                // option/snell.go v5 obfs: none|http only;
                // protocol/snell/inbound.go
                // validateSnellInboundObfs gives tls the
                // dedicated ShadowTLS hint (OUT-11).
                if obfs_mode == "tls" {
                    return Err(invalid(
                        "snell: TLS obfs is unsupported for version 5; use ShadowTLS instead",
                    ));
                }
                if !matches!(obfs_mode.as_str(), "" | "none" | "http") {
                    bad.push(format!("obfs_mode {obfs_mode} (unknown obfs mode)"));
                }
                if !mode.is_empty() {
                    bad.push("mode (version 6 only)".into());
                }
            } else {
                // snellv6 ParseMode: ""/default (shaped),
                // unshaped, unsafe-raw.
                if !matches!(mode.as_str(), "" | "default" | "unshaped" | "unsafe-raw") {
                    bad.push(format!("mode {mode} (unknown v6 mode)"));
                }
                if !obfs_mode.is_empty() && obfs_mode != "none" {
                    bad.push("obfs_mode (version 5 only)".into());
                }
            }
            if !bad.is_empty() {
                return Err(invalid(format!(
                    "snell inbound: unimplemented fields: {}",
                    bad.join(", ")
                )));
            }
            // option/snell.go SnellInboundOptions.UnmarshalJSON
            // multi-user validation: field *presence* matters,
            // not just non-empty values ("psk":"" at top level
            // is still configured, a null/empty userkey in psk
            // mode is still present; snell_test.go
            // TestSnellInboundMultiUserAuthentication).
            let mua = get_str(obj, "multi_user_authentication").unwrap_or_default();
            let mua_configured = obj.contains_key("multi_user_authentication");
            let raw_users: Vec<&Map<String, Value>> = match obj.get("users") {
                None => Vec::new(),
                Some(Value::Array(users)) => {
                    let mut out = Vec::with_capacity(users.len());
                    for user in users {
                        out.push(obj_of(user, "snell inbound user")?);
                    }
                    out
                }
                Some(_) => return Err(invalid("snell inbound users must be an array")),
            };
            let top_psk = get_str(obj, "psk").unwrap_or_default();
            let top_psk_configured = obj.contains_key("psk");
            let non_empty =
                |u: &Map<String, Value>, key: &str| get_str(u, key).is_some_and(|v| !v.is_empty());
            if raw_users.is_empty() {
                if mua_configured {
                    return Err(invalid("snell: multi_user_authentication requires users"));
                }
                if !top_psk_configured || top_psk.is_empty() {
                    return Err(invalid("snell: psk is required"));
                }
            } else {
                // Empty mua defaults to userkey upstream.
                match mua.as_str() {
                    "" | "userkey" => {
                        if !top_psk_configured || top_psk.is_empty() {
                            return Err(invalid(
                                "snell: psk is required with userkey multi-user authentication",
                            ));
                        }
                        for (index, user) in raw_users.iter().enumerate() {
                            if user.contains_key("psk") {
                                return Err(invalid(format!(
                                    "snell: users[{index}].psk is not allowed with userkey authentication"
                                )));
                            }
                            if !user.contains_key("userkey") || !non_empty(user, "userkey") {
                                return Err(invalid(format!(
                                    "snell: users[{index}].userkey is required"
                                )));
                            }
                        }
                    }
                    "psk" => {
                        // Runtime limitation stated at parse
                        // time, not first connection:
                        // unsafe-raw carries no encryption, so
                        // there is no per-user PSK material on
                        // the wire to identify a user by.
                        // Shaped (default) and unshaped identify
                        // the user by trial decryption
                        // (proto snell handle_snell_server).
                        if version == 6 && mode == "unsafe-raw" {
                            return Err(invalid(
                                "snell: psk multi-user authentication with unsafe-raw mode unimplemented; use default/unshaped or userkey authentication",
                            ));
                        }
                        if top_psk_configured {
                            return Err(invalid(
                                "snell: top-level psk is not allowed with psk multi-user authentication",
                            ));
                        }
                        for (index, user) in raw_users.iter().enumerate() {
                            if user.contains_key("userkey") {
                                return Err(invalid(format!(
                                    "snell: users[{index}].userkey is not allowed with psk authentication"
                                )));
                            }
                            if !user.contains_key("psk") || !non_empty(user, "psk") {
                                return Err(invalid(format!(
                                    "snell: users[{index}].psk is required"
                                )));
                            }
                        }
                    }
                    _ => {
                        return Err(invalid(format!(
                            "snell: unknown multi_user_authentication: {mua}"
                        )))
                    }
                }
            }
            InboundKind::Snell {
                listen: parse_listen(obj, "snell inbound")?,
                version,
                psk: top_psk,
                users: parse_named_users(obj, "snell inbound", &["name", "userkey", "psk"])?,
                obfs_mode,
                mode,
                multi_user_authentication: mua,
            }
        }
        "cns" => {
            check_keys(obj, &keys_with(&["key", "password", "flag"]), "cns inbound")?;
            let key = get_str(obj, "key").unwrap_or_default();
            let flag = get_str(obj, "flag").unwrap_or_default();
            let key = if key.is_empty() {
                "Meng".to_string()
            } else {
                key
            };
            let flag = if flag.is_empty() {
                "httpUDP".to_string()
            } else {
                flag
            };
            let token = |v: &str| {
                !v.is_empty()
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            };
            if !token(&key) || !token(&flag) {
                return Err(invalid("invalid CNS key or UDP flag"));
            }
            InboundKind::Cns {
                listen: parse_listen(obj, "cns inbound")?,
                key,
                password: get_str(obj, "password").unwrap_or_default(),
                flag,
            }
        }
        "shadowsocksr" => {
            return Err(invalid(
                "ShadowsocksR is deprecated and removed in sing-box 1.6.0",
            ));
        }
        "cloudflared" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "token",
                    "ha_connections",
                    "protocol",
                    "post_quantum",
                    "edge_ip_version",
                    "datagram_version",
                    "grace_period",
                    "region",
                    "control_dialer",
                    "tunnel_dialer",
                ],
                "cloudflared inbound",
            )?;
            let protocol = get_str(obj, "protocol").unwrap_or_default();
            if !matches!(protocol.as_str(), "" | "auto" | "quic" | "http2" | "h2mux") {
                return Err(invalid(format!(
                    "cloudflared inbound: unknown protocol: {protocol}"
                )));
            }
            let edge_ip_version = obj
                .get("edge_ip_version")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if ![0, 4, 6].contains(&edge_ip_version) {
                return Err(invalid(format!(
                    "cloudflared inbound: unknown edge_ip_version: {edge_ip_version}"
                )));
            }
            let datagram_version = get_str(obj, "datagram_version").unwrap_or_default();
            if !matches!(datagram_version.as_str(), "" | "v2" | "v3") {
                return Err(invalid(format!(
                    "cloudflared inbound: unknown datagram_version: {datagram_version}"
                )));
            }
            let token = get_str(obj, "token").unwrap_or_default();
            if token.trim().is_empty() {
                return Err(invalid("cloudflared inbound: token is required"));
            }
            let ha_connections = obj
                .get("ha_connections")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if !(0..=255).contains(&ha_connections) {
                return Err(invalid(format!(
                    "cloudflared inbound: ha_connections out of range (0-255): {ha_connections}"
                )));
            }
            let grace_period = match get_str(obj, "grace_period").filter(|v| !v.is_empty()) {
                Some(text) => Some(parse_duration(&text).ok_or_else(|| {
                    invalid(format!("cloudflared inbound: invalid grace_period: {text}"))
                })?),
                None => None,
            };
            let region = get_str(obj, "region").unwrap_or_default();
            if !region.is_empty()
                && !region
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(invalid(format!(
                    "cloudflared inbound: invalid region: {region}"
                )));
            }
            let parse_dialer = |key: &str| -> Result<CloudflaredDialer, ConfigError> {
                let Some(value) = obj.get(key).filter(|v| !v.is_null()) else {
                    return Ok(CloudflaredDialer::default());
                };
                let dialer_obj = value.as_object().ok_or_else(|| {
                    invalid(format!("cloudflared inbound: {key} must be an object"))
                })?;
                check_keys(
                    dialer_obj,
                    DIALER_KEYS,
                    &format!("cloudflared inbound {key}"),
                )?;
                for unsupported in ["domain_resolver", "domain_strategy"] {
                    if dialer_obj.get(unsupported).is_some_and(|v| !v.is_null()) {
                        return Err(invalid(format!(
                            "cloudflared inbound: {key}.{unsupported} is unimplemented"
                        )));
                    }
                }
                Ok(CloudflaredDialer {
                    detour: get_str(dialer_obj, "detour").filter(|v| !v.is_empty()),
                    dialer: parse_dialer_options(
                        dialer_obj,
                        &format!("cloudflared inbound {key}"),
                    )?,
                })
            };
            InboundKind::Cloudflared(Box::new(CloudflaredOptions {
                token,
                ha_connections: ha_connections as u32,
                protocol,
                post_quantum: get_bool(obj, "post_quantum"),
                edge_ip_version,
                datagram_version,
                grace_period,
                region,
                control_dialer: parse_dialer("control_dialer")?,
                tunnel_dialer: parse_dialer("tunnel_dialer")?,
            }))
        }
        "tailcat" => {
            let mut allowed: Vec<&str> = vec![
                "type",
                "tag",
                "private_key",
                "pre_shared_key",
                "users",
                "derp_map_url",
                "derp_region",
                "derp_servers",
                "http_client",
            ];
            allowed.extend_from_slice(DIALER_KEYS);
            check_keys(obj, &allowed, "tailcat inbound")?;
            InboundKind::Unimplemented {
                type_name: ty.clone(),
                reason: "tailcat inbound is unimplemented: tailcat is a control-plane-free DERP/disco/WireGuard mesh node (protocol/tailscale/tailcat_*.go), which the tsnet sidecar cannot provide (tsnet requires a control server); use a tailscale endpoint instead"
                    .into(),
            }
        }
        "ebpf" => {
            // Removed 2026-12-20 by user decision. Official/SBR
            // sing-box has this inbound type (option/ebpf.go,
            // with_ebpf build); rejecting it is a deliberate
            // deviation, stated explicitly instead of a generic
            // unknown-type error.
            return Err(invalid(
                "ebpf inbound was removed from this kernel and is not supported; remove it from the configuration",
            ));
        }
        other => return Err(invalid(format!("unknown inbound type: {other}"))),
    };
    Ok(Inbound { tag, kind })
}

/// TUN inbound: `option/tun.go` + `protocol/tun/inbound.go` NewInbound
/// validation. All problems are collected and reported at once.
pub(crate) fn parse_tun(obj: &Map<String, Value>) -> Result<TunOptions, ConfigError> {
    const KEYS: &[&str] = &[
        "type",
        "tag",
        "interface_name",
        "netns",
        "mtu",
        "address",
        "dns_mode",
        "dns_address",
        "auto_route",
        "iproute2_table_index",
        "iproute2_rule_index",
        "auto_redirect",
        "auto_redirect_disable_mark_mode",
        "auto_redirect_input_mark",
        "auto_redirect_output_mark",
        "auto_redirect_reset_mark",
        "auto_redirect_nfqueue",
        "auto_redirect_iproute2_fallback_rule_index",
        "exclude_mptcp",
        "loopback_address",
        "strict_route",
        "route_address",
        "route_address_set",
        "route_exclude_address",
        "route_exclude_address_set",
        "include_interface",
        "exclude_interface",
        "include_uid",
        "include_uid_range",
        "exclude_uid",
        "exclude_uid_range",
        "include_android_user",
        "include_package",
        "exclude_package",
        "include_mac_address",
        "exclude_mac_address",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "multi_queue",
        "platform",
        "stack",
        // Deprecated/removed upstream fields: recognized so the official
        // rejection messages can be produced instead of "unknown field".
        "gso",
        "inet4_address",
        "inet6_address",
        "inet4_route_address",
        "inet6_route_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
        "endpoint_independent_nat",
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
    ];
    let mut problems: Vec<String> = Vec::new();
    // GEN-01: unknown tun fields are a decode error upstream
    // (DisallowUnknownFields); collected with the rest.
    for key in obj.keys() {
        if !KEYS.contains(&key.as_str()) {
            problems.push(format!("tun inbound: unknown/unimplemented field: {key}"));
        }
    }
    // protocol/tun/inbound.go NewInbound legacy rejections (verbatim).
    if [
        "inet4_address",
        "inet6_address",
        "inet4_route_address",
        "inet6_route_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
    ]
    .iter()
    .any(|k| !get_str_list(obj, k).is_empty())
    {
        problems.push(
            "legacy tun address fields are deprecated in sing-box 1.10.0 and removed in sing-box 1.12.0"
                .into(),
        );
    }
    if get_bool(obj, "gso") {
        problems.push(
            "GSO option in tun is deprecated in sing-box 1.11.0 and removed in sing-box 1.12.0"
                .into(),
        );
    }
    if get_bool(obj, "sniff")
        || get_bool(obj, "sniff_override_destination")
        || obj.get("sniff_timeout").is_some_and(|v| !v.is_null())
        || get_str(obj, "domain_strategy").is_some_and(|s| !s.is_empty())
        || get_bool(obj, "udp_disable_domain_unmapping")
    {
        problems.push(
            "legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/en/docs/migration/#migrate-legacy-inbound-fields-to-rule-actions"
                .into(),
        );
    }
    // endpoint_independent_nat is not a current field;
    // official ignores it as unknown (IN-28).

    let mut tun = TunOptions {
        interface_name: get_str(obj, "interface_name").filter(|s| !s.is_empty()),
        netns: get_str(obj, "netns").filter(|s| !s.is_empty()),
        dns_mode: get_str(obj, "dns_mode").unwrap_or_default(),
        dns_address: get_str_list(obj, "dns_address"),
        auto_route: get_bool(obj, "auto_route"),
        auto_redirect: get_bool(obj, "auto_redirect"),
        auto_redirect_disable_mark_mode: get_bool(obj, "auto_redirect_disable_mark_mode"),
        exclude_mptcp: get_bool(obj, "exclude_mptcp"),
        loopback_address: get_str_list(obj, "loopback_address"),
        strict_route: get_bool(obj, "strict_route"),
        route_address: get_str_list(obj, "route_address"),
        route_address_set: get_str_list(obj, "route_address_set"),
        route_exclude_address: get_str_list(obj, "route_exclude_address"),
        route_exclude_address_set: get_str_list(obj, "route_exclude_address_set"),
        include_interface: get_str_list(obj, "include_interface"),
        exclude_interface: get_str_list(obj, "exclude_interface"),
        include_uid_range: get_str_list(obj, "include_uid_range"),
        exclude_uid_range: get_str_list(obj, "exclude_uid_range"),
        include_package: get_str_list(obj, "include_package"),
        exclude_package: get_str_list(obj, "exclude_package"),
        include_mac_address: get_str_list(obj, "include_mac_address"),
        exclude_mac_address: get_str_list(obj, "exclude_mac_address"),
        udp_mapping: get_str(obj, "udp_mapping").unwrap_or_default(),
        udp_filtering: get_str(obj, "udp_filtering").unwrap_or_default(),
        multi_queue: get_bool(obj, "multi_queue"),
        stack: get_str(obj, "stack").unwrap_or_default(),
        address: get_str_list(obj, "address"),
        ..Default::default()
    };

    // Wrong-typed scalar fields must not silently default.
    let mut check_str = |key: &str| {
        if let Some(v) = obj.get(key) {
            if !v.is_string() {
                problems.push(format!("tun inbound: {key} must be a string"));
            }
        }
    };
    for key in [
        "interface_name",
        "netns",
        "dns_mode",
        "udp_mapping",
        "udp_filtering",
        "stack",
    ] {
        check_str(key);
    }
    let mut get_u32 = |key: &str| -> u32 {
        match obj.get(key) {
            None | Some(Value::Null) => 0,
            Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key} must be an unsigned integer"));
                    0
                }
            },
        }
    };
    tun.mtu = get_u32("mtu");
    tun.udp_nat_max = get_u32("udp_nat_max");
    let mut get_i64 = |key: &str| -> i64 {
        match obj.get(key) {
            None => 0,
            Some(v) => match v.as_i64() {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key} must be an integer"));
                    0
                }
            },
        }
    };
    tun.iproute2_table_index = get_i64("iproute2_table_index");
    tun.iproute2_rule_index = get_i64("iproute2_rule_index");
    tun.auto_redirect_iproute2_fallback_rule_index =
        get_i64("auto_redirect_iproute2_fallback_rule_index");
    tun.auto_redirect_nfqueue = match obj.get("auto_redirect_nfqueue") {
        None => 0,
        Some(v) => match v.as_u64().and_then(|n| u16::try_from(n).ok()) {
            Some(n) => n,
            None => {
                problems.push("tun inbound: auto_redirect_nfqueue must be 0-65535".into());
                0
            }
        },
    };
    // FwMark (option/tun.go): number, or string parsed base-0 ("0x...").
    let mut get_mark = |key: &str| -> u32 {
        match obj.get(key) {
            None | Some(Value::Null) => 0,
            Some(Value::Number(n)) => match n.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                    0
                }
            },
            Some(Value::String(s)) => match parse_fwmark(s) {
                Some(n) => n,
                None => {
                    problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                    0
                }
            },
            Some(_) => {
                problems.push(format!("tun inbound: {key}: invalid number or string mark"));
                0
            }
        }
    };
    tun.auto_redirect_input_mark = get_mark("auto_redirect_input_mark");
    tun.auto_redirect_output_mark = get_mark("auto_redirect_output_mark");
    tun.auto_redirect_reset_mark = get_mark("auto_redirect_reset_mark");

    let mut get_u32_list = |key: &str| -> Vec<u32> {
        match obj.get(key) {
            None => Vec::new(),
            Some(Value::Number(n)) => match n.as_u64().and_then(|n| u32::try_from(n).ok()) {
                Some(n) => vec![n],
                None => {
                    problems.push(format!("tun inbound: {key} must be unsigned integers"));
                    Vec::new()
                }
            },
            Some(Value::Array(a)) => {
                let mut out = Vec::new();
                for v in a {
                    match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                        Some(n) => out.push(n),
                        None => {
                            problems.push(format!("tun inbound: {key} must be unsigned integers"))
                        }
                    }
                }
                out
            }
            Some(_) => {
                problems.push(format!("tun inbound: {key} must be unsigned integers"));
                Vec::new()
            }
        }
    };
    tun.include_uid = get_u32_list("include_uid");
    tun.exclude_uid = get_u32_list("exclude_uid");
    tun.include_android_user = match obj.get("include_android_user") {
        None => Vec::new(),
        Some(Value::Number(n)) => n.as_i64().into_iter().collect(),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_i64).collect(),
        Some(_) => {
            problems.push("tun inbound: include_android_user must be integers".into());
            Vec::new()
        }
    };

    // Prefix/address validation (netip.Prefix / netip.Addr upstream).
    for (key, list) in [
        ("address", &tun.address),
        ("route_address", &tun.route_address),
        ("route_exclude_address", &tun.route_exclude_address),
    ] {
        for prefix in list {
            if parse_cidr(prefix).is_none() {
                problems.push(format!("tun inbound: invalid {key} prefix: {prefix}"));
            }
        }
    }
    for (key, list) in [
        ("dns_address", &tun.dns_address),
        ("loopback_address", &tun.loopback_address),
    ] {
        for addr in list {
            if addr.parse::<std::net::IpAddr>().is_err() {
                problems.push(format!("tun inbound: invalid {key} address: {addr}"));
            }
        }
    }
    if !matches!(tun.dns_mode.as_str(), "" | "disabled" | "native" | "hijack") {
        problems.push(format!("tun inbound: unknown dns_mode: {}", tun.dns_mode));
    }
    for (key, value) in [
        ("udp_mapping", &tun.udp_mapping),
        ("udp_filtering", &tun.udp_filtering),
    ] {
        if !matches!(
            value.as_str(),
            "" | "endpoint_independent" | "address_dependent" | "address_and_port_dependent"
        ) {
            problems.push(format!(
                "tun inbound: {key}: unknown UDP NAT behavior: {value}"
            ));
        }
    }
    // sing-tun stack.go NewStack names; unknown stack is an error there.
    if !matches!(
        tun.stack.as_str(),
        "" | "go" | "system" | "gvisor" | "mixed"
    ) {
        problems.push(format!("unknown stack: {}", tun.stack));
    }
    // protocol/tun/inbound.go: multi_queue requires the
    // sing-tun own stack ("" / "go").
    if tun.multi_queue && !matches!(tun.stack.as_str(), "" | "go") {
        problems.push(
            "`multi_queue` requires sing-tun's own TCP/IP stack, remove `stack` to use it".into(),
        );
    }
    // protocol/tun/inbound.go: auto_redirect requires auto_route.
    if tun.auto_redirect && !tun.auto_route {
        problems.push("`auto_route` is required by `auto_redirect`".into());
    }
    // uid ranges "start:end" (protocol/tun/inbound.go parseRange).
    for (key, list) in [
        ("include_uid_range", &tun.include_uid_range),
        ("exclude_uid_range", &tun.exclude_uid_range),
    ] {
        for range in list {
            let valid = range
                .split_once(':')
                .is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok());
            if !valid {
                problems.push(format!("tun inbound: parse {key}: invalid range: {range}"));
            }
        }
    }
    // MAC addresses (net.ParseMAC upstream).
    for (key, list) in [
        ("include_mac_address", &tun.include_mac_address),
        ("exclude_mac_address", &tun.exclude_mac_address),
    ] {
        for mac in list {
            let parts: Vec<&str> = mac.split([':', '-']).collect();
            let valid = parts.len() == 6
                && parts
                    .iter()
                    .all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok());
            if !valid {
                problems.push(format!(
                    "tun inbound: parse {key}: invalid MAC address: {mac}"
                ));
            }
        }
    }
    // UDPTimeoutCompat: number = seconds, else Go duration string.
    tun.udp_timeout = match obj.get("udp_timeout") {
        None => None,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(secs) if secs >= 0 => Some(format!("{secs}s")),
            Some(_) => None,
            _ => {
                problems.push("tun inbound: invalid udp_timeout".into());
                None
            }
        },
        Some(Value::String(s)) => {
            if s.starts_with('-') {
                None
            } else if parse_duration(s).is_some() {
                Some(s.clone())
            } else {
                problems.push(format!("tun inbound: invalid udp_timeout: {s}"));
                None
            }
        }
        Some(_) => {
            problems.push("tun inbound: invalid udp_timeout".into());
            None
        }
    };
    // platform.http_proxy (option/tun_platform.go).
    if let Some(platform) = obj.get("platform") {
        match platform.as_object() {
            None => problems.push("tun inbound: platform must be an object".into()),
            Some(platform) => {
                let _ = platform;
                if let Some(proxy) = platform.get("http_proxy") {
                    match proxy.as_object() {
                        None => problems
                            .push("tun inbound: platform.http_proxy must be an object".into()),
                        Some(proxy) => {
                            tun.platform = Some(TunPlatformOptions {
                                http_proxy: Some(TunHttpProxyOptions {
                                    enabled: get_bool(proxy, "enabled"),
                                    server: get_str(proxy, "server"),
                                    server_port: get_u16(proxy, "server_port"),
                                    bypass_domain: get_str_list(proxy, "bypass_domain"),
                                    match_domain: get_str_list(proxy, "match_domain"),
                                }),
                            });
                        }
                    }
                } else {
                    tun.platform = Some(TunPlatformOptions::default());
                }
            }
        }
    }

    if problems.is_empty() {
        Ok(tun)
    } else {
        Err(invalid(problems.join("; ")))
    }
}

#[cfg(test)]
mod set_system_proxy_tests {
    use super::*;

    fn parse_one(json: &str) -> Result<Inbound, ConfigError> {
        let value: Value = serde_json::from_str(json).unwrap();
        parse_inbound(&value, 0)
    }

    #[test]
    fn mixed_and_http_accept_set_system_proxy() {
        let mixed =
            parse_one(r#"{"type":"mixed","listen_port":2080,"set_system_proxy":true}"#).unwrap();
        assert!(matches!(
            mixed.kind,
            InboundKind::Mixed {
                set_system_proxy: true,
                ..
            }
        ));
        let http =
            parse_one(r#"{"type":"http","listen_port":8080,"set_system_proxy":true}"#).unwrap();
        assert!(matches!(
            http.kind,
            InboundKind::Http {
                set_system_proxy: true,
                ..
            }
        ));
        // Default stays false.
        let plain = parse_one(r#"{"type":"mixed","listen_port":2080}"#).unwrap();
        assert!(matches!(
            plain.kind,
            InboundKind::Mixed {
                set_system_proxy: false,
                ..
            }
        ));
    }

    #[test]
    fn http3_and_naive_udp_require_tls_at_parse() {
        // protocol/http/inbound.go + protocol/naive/inbound.go
        // NewInbound construct-time TLS checks (beta.4).
        let error = parse_one(r#"{"type":"http","listen_port":8080,"version":3}"#)
            .unwrap_err()
            .to_string();
        assert!(error.contains("TLS is required for HTTP/3"), "{error}");
        parse_one(r#"{"type":"http","listen_port":8080,"version":[1,2]}"#).unwrap();
        // Naive default network is tcp+udp: TLS required even
        // without an explicit network list.
        let error = parse_one(
            r#"{"type":"naive","listen_port":8080,"users":[{"username":"u","password":"p"}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("TLS is required for QUIC server"), "{error}");
        parse_one(
            r#"{"type":"naive","listen_port":8080,"network":["tcp"],"users":[{"username":"u","password":"p"}]}"#,
        )
        .unwrap();
    }

    #[test]
    fn hysteria_zero_up_falls_back_to_mbps() {
        // protocol/hysteria/inbound.go: up wins only when > 0.
        let inbound = parse_one(
            r#"{"type":"hysteria","listen_port":8080,"up":0,"up_mbps":10,"down":0,"down_mbps":20,"tls":{"enabled":true}}"#,
        )
        .unwrap();
        assert!(matches!(
            inbound.kind,
            InboundKind::Hysteria {
                send_bps: 1_250_000,
                receive_bps: 2_500_000,
                ..
            }
        ));
    }

    #[test]
    fn http3_only_set_system_proxy_errors() {
        let error =
            parse_one(r#"{"type":"http","listen_port":8080,"version":3,"set_system_proxy":true,"tls":{"enabled":true}}"#)
                .unwrap_err()
                .to_string();
        assert!(
            error.contains("set_system_proxy requires HTTP/1 or HTTP/2"),
            "{error}"
        );
    }
}
