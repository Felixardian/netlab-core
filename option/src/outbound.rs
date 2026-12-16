use crate::*;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Outbound {
    pub tag: String,
    pub kind: OutboundKind,
    /// DialerOptions.network restriction (option/outbound.go);
    /// empty = all networks the outbound supports.
    pub network: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum OutboundKind {
    Direct {
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    Block,
    /// SBR extension (not in official sing-box): continue to next rule.
    Pass,
    Socks {
        server: String,
        server_port: u16,
        version: String,
        username: Option<String>,
        password: Option<String>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    Selector {
        outbounds: Vec<String>,
        default: Option<String>,
        interrupt_exist_connections: bool,
        group: GroupProviders,
    },
    UrlTest {
        outbounds: Vec<String>,
        url: Option<String>,
        interval: Option<String>,
        tolerance: Option<u16>,
        idle_timeout: Option<String>,
        interrupt_exist_connections: bool,
        group: GroupProviders,
    },
    Shadowsocks {
        server: String,
        server_port: u16,
        method: String,
        password: String,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
        multiplex: Option<MultiplexOptions>,
    },
    Vless {
        server: String,
        server_port: u16,
        uuid: String,
        flow: Option<String>,
        /// SBR/reF1nd extension (not in official sing-box).
        encryption: Option<String>,
        /// option/vless.go packet_encoding; None (absent) defaults
        /// to xudp, Some("") is plain length-prefixed UDP
        /// (protocol/vless/outbound.go NewOutbound).
        packet_encoding: Option<String>,
        tls: Option<TlsOptions>,
        transport: Option<Transport>,
        multiplex: Option<MultiplexOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    Vmess {
        server: String,
        server_port: u16,
        uuid: String,
        security: String,
        alter_id: i64,
        global_padding: bool,
        authenticated_length: bool,
        /// option/vmess.go packet_encoding: ""/absent = plain
        /// CommandUDP chunk packets, packetaddr, xudp
        /// (protocol/vmess/outbound.go NewOutbound switch).
        packet_encoding: String,
        tls: Option<TlsOptions>,
        transport: Option<Transport>,
        multiplex: Option<MultiplexOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    Trojan {
        server: String,
        server_port: u16,
        password: String,
        tls: Option<TlsOptions>,
        transport: Option<Transport>,
        multiplex: Option<MultiplexOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    AnyTls {
        server: String,
        server_port: u16,
        password: String,
        idle_session_check_interval: Option<String>,
        idle_session_timeout: Option<String>,
        min_idle_session: i64,
        client_metadata: String,
        tls: Option<TlsOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    ShadowTls {
        server: String,
        server_port: u16,
        version: u8,
        password: String,
        tls: Option<TlsOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/hysteria2.go Hysteria2OutboundOptions.
    Hysteria2 {
        server: String,
        server_port: u16,
        up_mbps: i64,
        down_mbps: i64,
        /// Salamander obfs password (only obfs type implemented).
        obfs_password: Option<String>,
        password: String,
        tls: Option<TlsOptions>,
        quic: QuicOptions,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/tuic.go TUICOutboundOptions.
    Tuic {
        server: String,
        server_port: u16,
        uuid: String,
        password: String,
        congestion_control: String,
        udp_relay_mode: String,
        udp_over_stream: bool,
        zero_rtt_handshake: bool,
        heartbeat: Option<String>,
        tls: Option<TlsOptions>,
        quic: QuicOptions,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/ssh.go SSHOutboundOptions.
    Ssh {
        server: String,
        server_port: u16,
        user: String,
        password: String,
        private_key: Vec<String>,
        private_key_path: String,
        private_key_passphrase: String,
        host_key: Vec<String>,
        host_key_algorithms: Vec<String>,
        client_version: String,
        cipher: Vec<String>,
        mac: Vec<String>,
        kex_algorithm: Vec<String>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/simple.go HTTPOutboundOptions (HTTP/1 CONNECT subset;
    /// version 2/3 error explicitly, see parse).
    Http {
        server: String,
        server_port: u16,
        username: String,
        password: String,
        path: String,
        headers: Vec<(String, String)>,
        version: i64,
        tls: Option<TlsOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// SBR extension (not in official sing-box).
    LoadBalance {
        outbounds: Vec<String>,
        strategy: Option<String>,
        group: GroupProviders,
    },
}

/// Endpoint node (`option/options.go` endpoints; endpoints share the
/// outbound tag namespace and can be routed to / group members).
pub(crate) fn parse_outbound(v: &Value, index: usize) -> Result<Outbound, ConfigError> {
    parse_outbound_tagged(v, index, true)
}

/// Provider nodes keep an empty tag when unset: the provider adapter
/// names them `<provider>/<index>` (adapter/provider/adapter.go
/// resolveOutboundTags), unlike top-level outbounds.
pub(crate) fn parse_outbound_tagged(
    v: &Value,
    index: usize,
    default_tag: bool,
) -> Result<Outbound, ConfigError> {
    let obj = obj_of(v, "outbound")?;
    let ty = get_str(obj, "type").ok_or_else(|| invalid("outbound missing type"))?;
    let tag = if default_tag {
        tag_of(obj, index)
    } else {
        get_str(obj, "tag").unwrap_or_default()
    };
    let kind = match ty.as_str() {
        "direct" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "detour",
                    "domain_resolver",
                    "network",
                    "override_address",
                    "override_port",
                ],
                "direct outbound",
            )?;
            // option/direct.go: deprecated override fields are rejected.
            if obj.contains_key("override_address") || obj.contains_key("override_port") {
                return Err(invalid(
                    "destination override fields in direct outbound are deprecated, use route options instead",
                ));
            }
            OutboundKind::Direct {
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "block" => {
            check_keys(obj, &["type", "tag"], "block outbound")?;
            OutboundKind::Block
        }
        "pass" => {
            check_keys(obj, &["type", "tag"], "pass outbound")?;
            OutboundKind::Pass
        }
        "socks" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "detour",
                    "server",
                    "server_port",
                    "version",
                    "username",
                    "password",
                    "network",
                    "domain_resolver",
                ],
                "socks outbound",
            )?;
            let version = get_str(obj, "version").unwrap_or_else(|| "5".into());
            if version != "5" {
                return Err(invalid(format!(
                    "socks outbound version {version} is unimplemented (only 5)"
                )));
            }
            OutboundKind::Socks {
                server: get_str(obj, "server")
                    .ok_or_else(|| invalid("socks outbound missing server"))?,
                server_port: get_u16(obj, "server_port")
                    .ok_or_else(|| invalid("socks outbound missing server_port"))?,
                version,
                username: get_str(obj, "username"),
                password: get_str(obj, "password"),
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "shadowsocks" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "method",
                "password",
                "plugin",
                "plugin_opts",
                "network",
                "udp_over_tcp",
                "multiplex",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "shadowsocks outbound")?;
            let mut extra = Vec::new();
            if get_str(obj, "plugin").is_some_and(|p| !p.is_empty()) {
                extra.push("plugin");
            }
            if obj.get("udp_over_tcp").is_some_and(|v| {
                v == &Value::Bool(true) || v.get("enabled").and_then(Value::as_bool) == Some(true)
            }) {
                extra.push("udp_over_tcp");
            }
            collect_unimpl(obj, "shadowsocks outbound", &extra)?;
            let method = get_str(obj, "method")
                .ok_or_else(|| invalid("shadowsocks outbound missing method"))?;
            if !SS_METHODS.contains(&method.as_str()) {
                return Err(invalid(format!("unknown shadowsocks method: {method}")));
            }
            let (server, server_port) = server_of(obj, "shadowsocks outbound")?;
            OutboundKind::Shadowsocks {
                server,
                server_port,
                method,
                password: get_str(obj, "password").unwrap_or_default(),
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
                multiplex: parse_multiplex(obj, "shadowsocks outbound")?,
            }
        }
        "vless" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "uuid",
                "flow",
                "encryption",
                "network",
                "tls",
                "multiplex",
                "transport",
                "packet_encoding",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "vless outbound")?;
            collect_unimpl(obj, "vless outbound", &[])?;
            // protocol/vless/outbound.go packet_encoding switch:
            // absent defaults to xudp, "" is plain, packetaddr/xudp.
            let packet_encoding = get_str(obj, "packet_encoding");
            if let Some(pe) = &packet_encoding {
                if !["", "packetaddr", "xudp"].contains(&pe.as_str()) {
                    return Err(invalid(format!("unknown packet encoding: {pe}")));
                }
            }
            // sing-vmess/vless/client.go NewClient flow switch.
            let flow = get_str(obj, "flow");
            if let Some(f) = &flow {
                if !f.is_empty() && f != "xtls-rprx-vision" {
                    return Err(invalid(format!("unsupported flow: {f}")));
                }
            }
            // SBR extension encryption (mlkem768x25519plus) is
            // parsed/validated by proto at dial time (config.go
            // NewClient); keep the raw string here.
            let (server, server_port) = server_of(obj, "vless outbound")?;
            let (tls, transport) = parse_tls_transport(obj, "vless outbound")?;
            OutboundKind::Vless {
                server,
                server_port,
                uuid: get_str(obj, "uuid").ok_or_else(|| invalid("vless outbound missing uuid"))?,
                flow: flow.filter(|f| !f.is_empty()),
                encryption: get_str(obj, "encryption"),
                packet_encoding,
                tls,
                transport,
                multiplex: parse_multiplex(obj, "vless outbound")?,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "vmess" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "uuid",
                "security",
                "alter_id",
                "global_padding",
                "authenticated_length",
                "network",
                "tls",
                "packet_encoding",
                "multiplex",
                "transport",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "vmess outbound")?;
            collect_unimpl(obj, "vmess outbound", &[])?;
            // option/vmess.go security enum; sing-vmess client.go NewClient
            // rejects anything else ("unsupported security type").
            let security = get_str(obj, "security").unwrap_or_default();
            if ![
                "",
                "auto",
                "none",
                "zero",
                "aes-128-cfb",
                "aes-128-gcm",
                "chacha20-poly1305",
            ]
            .contains(&security.as_str())
            {
                return Err(invalid(format!(
                    "vmess: unsupported security type {security}"
                )));
            }
            // protocol/vmess/outbound.go packet_encoding switch.
            let packet_encoding = get_str(obj, "packet_encoding").unwrap_or_default();
            if !["", "packetaddr", "xudp"].contains(&packet_encoding.as_str()) {
                return Err(invalid(format!(
                    "unknown packet encoding: {packet_encoding}"
                )));
            }
            let alter_id = obj.get("alter_id").and_then(Value::as_i64).unwrap_or(0);
            if alter_id < 0 {
                return Err(invalid("vmess outbound: alter_id must not be negative"));
            }
            let (server, server_port) = server_of(obj, "vmess outbound")?;
            let (tls, transport) = parse_tls_transport(obj, "vmess outbound")?;
            OutboundKind::Vmess {
                server,
                server_port,
                uuid: get_str(obj, "uuid").ok_or_else(|| invalid("vmess outbound missing uuid"))?,
                security,
                alter_id,
                global_padding: get_bool(obj, "global_padding"),
                authenticated_length: get_bool(obj, "authenticated_length"),
                packet_encoding,
                tls,
                transport,
                multiplex: parse_multiplex(obj, "vmess outbound")?,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "trojan" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "password",
                "network",
                "tls",
                "multiplex",
                "transport",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "trojan outbound")?;
            collect_unimpl(obj, "trojan outbound", &[])?;
            let (server, server_port) = server_of(obj, "trojan outbound")?;
            let (tls, transport) = parse_tls_transport(obj, "trojan outbound")?;
            OutboundKind::Trojan {
                server,
                server_port,
                password: get_str(obj, "password")
                    .ok_or_else(|| invalid("trojan outbound missing password"))?,
                tls,
                transport,
                multiplex: parse_multiplex(obj, "trojan outbound")?,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "anytls" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "password",
                "idle_session_check_interval",
                "idle_session_timeout",
                "min_idle_session",
                "client_metadata",
                "network",
                "tls",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "anytls outbound")?;
            // protocol/anytls/outbound.go NewOutbound.
            if get_bool(obj, "tcp_fast_open") {
                return Err(invalid(
                    "tcp_fast_open is not supported with anytls outbound",
                ));
            }
            collect_unimpl(obj, "anytls outbound", &[])?;
            for field in ["idle_session_check_interval", "idle_session_timeout"] {
                if let Some(v) = get_str(obj, field) {
                    if parse_duration(&v).is_none() {
                        return Err(invalid(format!("anytls outbound: invalid {field}: {v}")));
                    }
                }
            }
            let (server, server_port) = server_of(obj, "anytls outbound")?;
            let tls = parse_tls(obj, "anytls outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("anytls outbound: tls required"));
            }
            OutboundKind::AnyTls {
                server,
                server_port,
                password: get_str(obj, "password").unwrap_or_default(),
                idle_session_check_interval: get_str(obj, "idle_session_check_interval"),
                idle_session_timeout: get_str(obj, "idle_session_timeout"),
                min_idle_session: obj
                    .get("min_idle_session")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                client_metadata: get_str(obj, "client_metadata").unwrap_or_default(),
                tls,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "shadowtls" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "version",
                "password",
                "network",
                "tls",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "shadowtls outbound")?;
            collect_unimpl(obj, "shadowtls outbound", &[])?;
            // protocol/shadowtls/outbound.go: version 0 defaults to 1;
            // sing-shadowtls client.go NewClient rejects others.
            let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
            let version = match version {
                0 | 1 => 1u8,
                2 => 2,
                3 => 3,
                other => {
                    return Err(invalid(format!(
                        "shadowtls outbound: unknown protocol version: {other}"
                    )))
                }
            };
            let (server, server_port) = server_of(obj, "shadowtls outbound")?;
            let tls = parse_tls(obj, "shadowtls outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("shadowtls outbound: tls required"));
            }
            OutboundKind::ShadowTls {
                server,
                server_port,
                version,
                password: get_str(obj, "password").unwrap_or_default(),
                tls,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "hysteria2" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "server_ports",
                "hop_interval",
                "hop_interval_max",
                "up_mbps",
                "down_mbps",
                "obfs",
                "password",
                "network",
                "tls",
                "bbr_profile",
                "brutal_debug",
                "disable_chrome_parrot",
                "realm",
            ];
            keys.extend(QUIC_KEYS);
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "hysteria2 outbound")?;
            // protocol/hysteria2/outbound.go NewOutbound: obfs password
            // required, unknown obfs type rejected. Gecko/realm/port
            // hopping/brutal-debug are unimplemented here; detour needs
            // a UDP data plane through another outbound (not ported).
            let mut extra = vec!["detour", "hop_interval", "hop_interval_max", "realm"];
            if !get_str_list(obj, "server_ports").is_empty() {
                extra.push("server_ports");
            }
            if get_bool(obj, "brutal_debug") {
                extra.push("brutal_debug");
            }
            match get_str(obj, "bbr_profile").as_deref() {
                None | Some("" | "standard") => {}
                Some("conservative" | "aggressive") => extra.push("bbr_profile"),
                Some(other) => {
                    return Err(invalid(format!("unknown bbr_profile: {other}")));
                }
            }
            let mut obfs_password = None;
            if let Some(obfs) = obj.get("obfs") {
                let obfs = obj_of(obfs, "hysteria2 obfs")?;
                check_keys(
                    obfs,
                    &["type", "password", "min_packet_size", "max_packet_size"],
                    "hysteria2 obfs",
                )?;
                if get_str(obfs, "password").is_none_or(|p| p.is_empty()) {
                    return Err(invalid("missing obfs password"));
                }
                match get_str(obfs, "type").as_deref() {
                    Some("salamander") => obfs_password = get_str(obfs, "password"),
                    Some("gecko") => extra.push("obfs(gecko)"),
                    other => {
                        return Err(invalid(format!(
                            "unknown obfs type: {}",
                            other.unwrap_or_default()
                        )));
                    }
                }
            }
            collect_unimpl(obj, "hysteria2 outbound", &extra)?;
            let up_mbps = obj.get("up_mbps").and_then(Value::as_i64).unwrap_or(0);
            let down_mbps = obj.get("down_mbps").and_then(Value::as_i64).unwrap_or(0);
            if up_mbps < 0 || down_mbps < 0 {
                return Err(invalid(
                    "hysteria2 outbound: up_mbps/down_mbps must not be negative",
                ));
            }
            let (server, server_port) = server_of(obj, "hysteria2 outbound")?;
            let tls = parse_tls(obj, "hysteria2 outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("hysteria2 outbound: tls required"));
            }
            OutboundKind::Hysteria2 {
                server,
                server_port,
                up_mbps,
                down_mbps,
                obfs_password,
                password: get_str(obj, "password").unwrap_or_default(),
                tls,
                quic: parse_quic(obj, "hysteria2 outbound")?,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "tuic" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "uuid",
                "password",
                "congestion_control",
                "udp_relay_mode",
                "udp_over_stream",
                "zero_rtt_handshake",
                "heartbeat",
                "network",
                "tls",
            ];
            keys.extend(QUIC_KEYS);
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "tuic outbound")?;
            collect_unimpl(obj, "tuic outbound", &["detour"])?;
            // protocol/tuic/outbound.go NewOutbound.
            let uuid = get_str(obj, "uuid").unwrap_or_default();
            if parse_uuid(&uuid).is_none() {
                return Err(invalid("invalid uuid"));
            }
            let udp_relay_mode = get_str(obj, "udp_relay_mode").unwrap_or_default();
            if !["", "native", "quic"].contains(&udp_relay_mode.as_str()) {
                return Err(invalid(format!("unknown udp_relay_mode: {udp_relay_mode}")));
            }
            let udp_over_stream = get_bool(obj, "udp_over_stream");
            if udp_over_stream && !udp_relay_mode.is_empty() {
                return Err(invalid("udp_over_stream is conflict with udp_relay_mode"));
            }
            // sing-quic tuic/client.go NewClient congestion switch;
            // new_reno has no quinn equivalent (cubic/bbr only).
            let congestion_control = get_str(obj, "congestion_control").unwrap_or_default();
            match congestion_control.as_str() {
                "" | "cubic" | "bbr" => {}
                "new_reno" => {
                    return Err(invalid(
                        "tuic outbound: congestion_control new_reno unimplemented",
                    ));
                }
                other => {
                    return Err(invalid(format!(
                        "unknown congestion control algorithm: {other}"
                    )));
                }
            }
            if let Some(hb) = get_str(obj, "heartbeat") {
                if parse_duration(&hb).is_none() {
                    return Err(invalid(format!("tuic outbound: invalid heartbeat: {hb}")));
                }
            }
            let (server, server_port) = server_of(obj, "tuic outbound")?;
            let tls = parse_tls(obj, "tuic outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("tuic outbound: tls required"));
            }
            OutboundKind::Tuic {
                server,
                server_port,
                uuid,
                password: get_str(obj, "password").unwrap_or_default(),
                congestion_control,
                udp_relay_mode,
                udp_over_stream,
                zero_rtt_handshake: get_bool(obj, "zero_rtt_handshake"),
                heartbeat: get_str(obj, "heartbeat"),
                tls,
                quic: parse_quic(obj, "tuic outbound")?,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "ssh" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "user",
                "password",
                "private_key",
                "private_key_path",
                "private_key_passphrase",
                "host_key",
                "host_key_algorithms",
                "client_version",
                "cipher",
                "mac",
                "kex_algorithm",
                "network",
            ];
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "ssh outbound")?;
            collect_unimpl(obj, "ssh outbound", &[])?;
            // protocol/ssh/outbound.go NewOutbound: server_port 0 -> 22,
            // user "" -> "root" (applied in core ssh.rs).
            let server = get_str(obj, "server")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| invalid("ssh outbound missing server"))?;
            OutboundKind::Ssh {
                server,
                server_port: get_u16(obj, "server_port").unwrap_or(0),
                user: get_str(obj, "user").unwrap_or_default(),
                password: get_str(obj, "password").unwrap_or_default(),
                private_key: get_str_list(obj, "private_key"),
                private_key_path: get_str(obj, "private_key_path").unwrap_or_default(),
                private_key_passphrase: get_str(obj, "private_key_passphrase").unwrap_or_default(),
                host_key: get_str_list(obj, "host_key"),
                host_key_algorithms: get_str_list(obj, "host_key_algorithms"),
                client_version: get_str(obj, "client_version").unwrap_or_default(),
                cipher: get_str_list(obj, "cipher"),
                mac: get_str_list(obj, "mac"),
                kex_algorithm: get_str_list(obj, "kex_algorithm"),
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "http" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "username",
                "password",
                "path",
                "headers",
                "version",
                "disable_version_fallback",
                "tls",
                "network",
            ];
            keys.extend(QUIC_KEYS);
            keys.extend(DIALER_UNIMPL);
            check_keys(obj, &keys, "http outbound")?;
            // transport/http/client.go NewClient/NewClientWithTLS:
            // version 3 requires TLS; path+Host header conflict;
            // version >= 2 rejects path/Host. HTTP/2 and HTTP/3
            // CONNECT are not ported yet and error explicitly
            // (official default version 0 resolves to 2 with TLS
            // fallback to 1; here 0/1 run HTTP/1 CONNECT).
            let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
            if ![0, 1, 2, 3].contains(&version) {
                return Err(invalid(format!(
                    "http outbound: invalid version: {version}"
                )));
            }
            let path = get_str(obj, "path").unwrap_or_default();
            let headers = parse_headers(obj, "http outbound")?;
            let host_header = headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("host") && !v.is_empty());
            if host_header && !path.is_empty() {
                return Err(invalid(
                    "Host header and path are not allowed at the same time",
                ));
            }
            if version >= 2 && (!path.is_empty() || host_header) {
                return Err(invalid("path and Host header are only supported by HTTP/1"));
            }
            let tls = parse_tls(obj, "http outbound")?;
            if version == 3 && !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("http outbound: tls required"));
            }
            let mut extra: Vec<&str> = Vec::new();
            if version >= 2 {
                extra.push("version(http2/http3 CONNECT)");
            }
            if get_bool(obj, "disable_version_fallback") && version >= 2 {
                extra.push("disable_version_fallback");
            }
            // HTTP2/QUIC option fields only take effect at version
            // 2/3 upstream; non-default values are unimplemented.
            for k in QUIC_KEYS {
                if obj.get(*k).is_some_and(|v| {
                    !v.is_null() && v != &Value::Bool(false) && v != &Value::from(0)
                }) {
                    extra.push(k);
                }
            }
            collect_unimpl(obj, "http outbound", &extra)?;
            let (server, server_port) = server_of(obj, "http outbound")?;
            OutboundKind::Http {
                server,
                server_port,
                username: get_str(obj, "username").unwrap_or_default(),
                password: get_str(obj, "password").unwrap_or_default(),
                path,
                headers,
                version,
                tls,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "selector" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "outbounds",
                    "providers",
                    "exclude",
                    "include",
                    "use_all_providers",
                    "default",
                    "interrupt_exist_connections",
                ],
                "selector outbound",
            )?;
            OutboundKind::Selector {
                outbounds: get_str_list(obj, "outbounds"),
                default: get_str(obj, "default").filter(|d| !d.is_empty()),
                interrupt_exist_connections: get_bool(obj, "interrupt_exist_connections"),
                group: parse_group_providers(obj, "selector outbound")?,
            }
        }
        "urltest" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "outbounds",
                    "providers",
                    "exclude",
                    "include",
                    "use_all_providers",
                    "url",
                    "interval",
                    "tolerance",
                    "idle_timeout",
                    "interrupt_exist_connections",
                    "fallback",
                ],
                "urltest outbound",
            )?;
            if obj
                .get("fallback")
                .and_then(|f| f.get("enabled"))
                .and_then(Value::as_bool)
                == Some(true)
            {
                return Err(invalid(
                    "urltest outbound: fallback (SBR extension) unimplemented",
                ));
            }
            OutboundKind::UrlTest {
                outbounds: get_str_list(obj, "outbounds"),
                url: get_str(obj, "url"),
                interval: get_str(obj, "interval"),
                tolerance: get_u16(obj, "tolerance"),
                idle_timeout: get_str(obj, "idle_timeout"),
                interrupt_exist_connections: get_bool(obj, "interrupt_exist_connections"),
                group: parse_group_providers(obj, "urltest outbound")?,
            }
        }
        "loadbalance" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "outbounds",
                    "providers",
                    "exclude",
                    "include",
                    "use_all_providers",
                    "url",
                    "interval",
                    "idle_timeout",
                    "ttl",
                    "strategy",
                ],
                "loadbalance outbound",
            )?;
            // option/group.go LoadBalanceOutboundOptions health-check
            // fields are not ported (round-robin only, see core docs).
            let mut bad = Vec::new();
            for k in ["url", "interval", "idle_timeout", "ttl"] {
                if get_str(obj, k).is_some_and(|v| !v.is_empty()) {
                    bad.push(k);
                }
            }
            if !bad.is_empty() {
                return Err(invalid(format!(
                    "loadbalance outbound: unimplemented fields: {}",
                    bad.join(", ")
                )));
            }
            OutboundKind::LoadBalance {
                outbounds: get_str_list(obj, "outbounds"),
                strategy: get_str(obj, "strategy"),
                group: parse_group_providers(obj, "loadbalance outbound")?,
            }
        }
        other => return Err(invalid(format!("unimplemented outbound type: {other}"))),
    };
    // DialerOptions.network (option/outbound.go): tcp/udp/icmp list.
    let network = get_str_list(obj, "network");
    for n in &network {
        if !["tcp", "udp", "icmp"].contains(&n.as_str()) {
            return Err(invalid(format!("unknown network: {n}")));
        }
    }
    Ok(Outbound { tag, kind, network })
}
