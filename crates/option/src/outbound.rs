use crate::*;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Outbound {
    pub tag: String,
    pub kind: OutboundKind,
    /// DialerOptions.network restriction (option/outbound.go);
    /// empty = all networks the outbound supports.
    pub network: Vec<String>,
    /// AbstractDialerOptions socket fields.
    pub dialer: platform::DialerOptions,
}

impl Outbound {
    /// Official type name (`constant/proxy.go`).
    pub fn type_name(&self) -> &'static str {
        self.kind.type_name()
    }
}

impl OutboundKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            OutboundKind::Direct { .. } => "direct",
            OutboundKind::Block => "block",
            OutboundKind::Pass => "pass",
            OutboundKind::Socks { .. } => "socks",
            OutboundKind::Selector { .. } => "selector",
            OutboundKind::UrlTest { .. } => "urltest",
            OutboundKind::LoadBalance { .. } => "loadbalance",
            OutboundKind::Shadowsocks { .. } => "shadowsocks",
            OutboundKind::Vless { .. } => "vless",
            OutboundKind::Vmess { .. } => "vmess",
            OutboundKind::Trojan { .. } => "trojan",
            OutboundKind::AnyTls { .. } => "anytls",
            OutboundKind::ShadowTls { .. } => "shadowtls",
            OutboundKind::Hysteria2 { .. } => "hysteria2",
            OutboundKind::Tuic { .. } => "tuic",
            OutboundKind::Ssh { .. } => "ssh",
            OutboundKind::Http { .. } => "http",
            OutboundKind::Naive { .. } => "naive",
            OutboundKind::Snell { .. } => "snell",
            OutboundKind::Hysteria { .. } => "hysteria",
            OutboundKind::Cns { .. } => "cns",
            OutboundKind::Tor { .. } => "tor",
            OutboundKind::Bridge { .. } => "bridge",
        }
    }

    /// (server, server_port) for kinds that dial a fixed
    /// endpoint; None for direct/block/groups/tor/bridge.
    /// Identity key for probe detour gating: the same front
    /// proxy carried by two providers has two tags
    /// (`<provider>/<tag>`) but one endpoint.
    pub fn server_endpoint(&self) -> Option<(&str, u16)> {
        let (server, server_port) = match self {
            OutboundKind::Socks {
                server,
                server_port,
                ..
            }
            | OutboundKind::Shadowsocks {
                server,
                server_port,
                ..
            }
            | OutboundKind::Vless {
                server,
                server_port,
                ..
            }
            | OutboundKind::Vmess {
                server,
                server_port,
                ..
            }
            | OutboundKind::Trojan {
                server,
                server_port,
                ..
            }
            | OutboundKind::AnyTls {
                server,
                server_port,
                ..
            }
            | OutboundKind::ShadowTls {
                server,
                server_port,
                ..
            }
            | OutboundKind::Hysteria2 {
                server,
                server_port,
                ..
            }
            | OutboundKind::Tuic {
                server,
                server_port,
                ..
            }
            | OutboundKind::Ssh {
                server,
                server_port,
                ..
            }
            | OutboundKind::Http {
                server,
                server_port,
                ..
            }
            | OutboundKind::Naive {
                server,
                server_port,
                ..
            }
            | OutboundKind::Snell {
                server,
                server_port,
                ..
            }
            | OutboundKind::Hysteria {
                server,
                server_port,
                ..
            }
            | OutboundKind::Cns {
                server,
                server_port,
                ..
            } => (server, server_port),
            _ => return None,
        };
        Some((server.as_str(), *server_port))
    }

    /// DialerOptions.detour tag (option/outbound.go), when set.
    pub fn detour(&self) -> Option<&str> {
        let detour = match self {
            OutboundKind::Direct { detour, .. }
            | OutboundKind::Socks { detour, .. }
            | OutboundKind::Shadowsocks { detour, .. }
            | OutboundKind::Vless { detour, .. }
            | OutboundKind::Vmess { detour, .. }
            | OutboundKind::Trojan { detour, .. }
            | OutboundKind::AnyTls { detour, .. }
            | OutboundKind::ShadowTls { detour, .. }
            | OutboundKind::Hysteria2 { detour, .. }
            | OutboundKind::Tuic { detour, .. }
            | OutboundKind::Ssh { detour, .. }
            | OutboundKind::Http { detour, .. }
            | OutboundKind::Naive { detour, .. }
            | OutboundKind::Snell { detour, .. }
            | OutboundKind::Hysteria { detour, .. }
            | OutboundKind::Cns { detour, .. }
            | OutboundKind::Tor { detour, .. } => detour,
            OutboundKind::Block
            | OutboundKind::Pass
            | OutboundKind::Selector { .. }
            | OutboundKind::UrlTest { .. }
            | OutboundKind::LoadBalance { .. }
            | OutboundKind::Bridge { .. } => return None,
        };
        detour.as_deref().filter(|d| !d.is_empty())
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum OutboundKind {
    Direct {
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
        /// option/direct.go proxy_protocol 0|1|2.
        proxy_protocol: u16,
    },
    Block,
    /// SBR extension (not in official sing-box): continue to next rule.
    Pass,
    Socks {
        server: String,
        server_port: u16,
        version: String,
        udp_over_tcp_enabled: bool,
        udp_over_tcp_version: i64,
        username: Option<String>,
        password: Option<String>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
        /// option/simple.go inner_domain_resolver (SOCKS4 only).
        inner_domain_resolver: Option<DomainResolver>,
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
        /// SBR extension `fallback` (option/group.go
        /// URLTestFallbackOptions): enabled + max_delay.
        fallback_enabled: bool,
        fallback_max_delay: Option<String>,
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
        udp_over_tcp_enabled: bool,
        udp_over_tcp_version: i64,
        /// SIP003 plugin (option/shadowsocks.go plugin/plugin_opts;
        /// transport/sip003). Empty = none.
        plugin: String,
        plugin_opts: String,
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
        disable_reuse: bool,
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
        realm: Option<Hy2Realm>,
        obfs_type: String,
        obfs_min_packet_size: i64,
        obfs_max_packet_size: i64,
        server_ports: Vec<String>,
        hop_interval: Option<String>,
        hop_interval_max: Option<String>,
        /// sing-quic congestion_meta2 profile name
        /// (standard/conservative/aggressive), empty = unset.
        bbr_profile: String,
        brutal_debug: bool,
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
    /// option/simple.go HTTPOutboundOptions: version 0 resolves
    /// per transport/http ResolveVersion (path/Host header -> 1,
    /// else 2); 1 = HTTP/1 CONNECT + CONNECT-UDP upgrade, 2 =
    /// HTTP/2 CONNECT/extended CONNECT, 3 = HTTP/3, with version
    /// fallback unless disable_version_fallback. Flattened
    /// HTTP2Options (v0/2) / QUICOptions (v3) in `quic`.
    Http {
        server: String,
        server_port: u16,
        username: String,
        password: String,
        path: String,
        headers: Vec<(String, String)>,
        version: i64,
        disable_version_fallback: bool,
        /// option/simple.go udp_fast_open: CONNECT-UDP returns
        /// before the response arrives; capsules are sent
        /// immediately and the response is verified async.
        udp_fast_open: bool,
        /// SBR extension (not in official sing-box): delete the
        /// Host header from the HTTP/1 CONNECT request; combined
        /// with a path suffix on the CONNECT request line.
        del_host: bool,
        /// option/http.go HTTPClientTransportOptions
        /// (embedded in HTTPOutboundOptions): pooled HTTP/2
        /// and cached HTTP/3 connections stop taking new
        /// streams once this old; version 1 rejects non-zero
        /// at decode (unmarshalVersionOptions).
        connection_rotation_interval: Option<String>,
        h3_congestion_control: String,
        quic: QuicOptions,
        tls: Option<TlsOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },

    /// option/naive.go NaiveOutboundOptions.
    Naive {
        server: String,
        server_port: u16,
        username: String,
        password: String,
        insecure_concurrency: i64,
        extra_headers: Vec<(String, String)>,
        stream_receive_window: Option<u64>,
        connection_receive_window: Option<u64>,
        /// option/naive.go ConnectionRotationInterval: pooled
        /// h2/h3 connections stop taking new streams once
        /// this old (0/unset = never).
        connection_rotation_interval: Option<String>,
        udp_over_tcp_enabled: bool,
        udp_over_tcp_version: i64,
        quic: bool,
        quic_congestion_control: String,
        quic_session_receive_window: Option<u64>,
        tls: Option<TlsOptions>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/snell.go SnellOutboundOptions (official version 4/6;
    /// SBR branch extends to 1-6 with quic_proxy_mode on v6 and
    /// simple-obfs http/tls layering, protocol/snell/outbound.go).
    Snell {
        server: String,
        server_port: u16,
        version: i64,
        psk: String,
        userkey: String,
        reuse: bool,
        obfs_mode: String,
        obfs_host: String,
        /// v6 mode: ""/default/unshaped/unsafe-raw.
        mode: String,
        quic_proxy_mode: bool,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/hysteria.go HysteriaOutboundOptions (v1).
    Hysteria {
        server: String,
        server_port: u16,
        server_ports: Vec<String>,
        hop_interval: Option<String>,
        /// Resolved send/receive rates in bytes/s (up/up_mbps,
        /// down/down_mbps; protocol/hysteria/outbound.go).
        send_bps: u64,
        receive_bps: u64,
        obfs: String,
        auth: String,
        tls: Option<TlsOptions>,
        quic: QuicOptions,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// SBR extension option/cns.go CNSOutboundOptions.
    Cns {
        server: String,
        server_port: u16,
        key: String,
        password: String,
        flag: String,
        headers: Vec<(String, String)>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/tor.go TorOutboundOptions. Official spawns an
    /// embedded/external tor process (protocol/tor/outbound.go,
    /// cretz/bine); here embedded Arti (crates/engine/src/tor.rs),
    /// external-process fields error explicitly at dial.
    Tor {
        executable_path: String,
        extra_args: Vec<String>,
        data_directory: String,
        torrc: Vec<(String, String)>,
        detour: Option<String>,
        domain_resolver: Option<DomainResolver>,
    },
    /// option/bridge.go BridgeOutboundOptions: L3-only platform
    /// backend (protocol/bridge); modeled, dialing errors.
    Bridge {
        interface: String,
        bridge_name: String,
        iproute2_table_index: i64,
        iproute2_rule_index: i64,
        domain_resolver: Option<DomainResolver>,
    },
    /// SBR extension (not in official sing-box).
    LoadBalance {
        outbounds: Vec<String>,
        strategy: Option<String>,
        /// SBR option/group.go LoadBalanceOutboundOptions health
        /// check fields (protocol/group/loadbalance.go).
        url: Option<String>,
        interval: Option<String>,
        idle_timeout: Option<String>,
        ttl: Option<String>,
        group: GroupProviders,
    },
}

/// option UDPOverTCPOptions: bool or {enabled, version}
/// (sing common/uot; version 1/2, default 2).
pub(crate) fn parse_udp_over_tcp_flag(obj: &serde_json::Map<String, Value>) -> (bool, i64) {
    match obj.get("udp_over_tcp") {
        Some(Value::Bool(enabled)) => (*enabled, 2),
        Some(v) => (
            v.get("enabled").and_then(Value::as_bool).unwrap_or(false),
            v.get("version").and_then(Value::as_i64).unwrap_or(2),
        ),
        None => (false, 2),
    }
}

pub(crate) fn parse_outbound(v: &Value, index: usize) -> Result<Outbound, ConfigError> {
    parse_outbound_tagged(v, index, true)
}

/// Endpoint node (`option/options.go` endpoints; endpoints share the
/// outbound tag namespace and can be routed to / group members).
/// Provider nodes keep an empty tag when unset: the provider adapter
/// names them `<provider>/<index>` (adapter/provider/adapter.go
/// resolveOutboundTags), unlike top-level outbounds.
pub(crate) fn parse_outbound_tagged(
    v: &Value,
    index: usize,
    default_tag: bool,
) -> Result<Outbound, ConfigError> {
    let obj = obj_of(v, "outbound")?;
    if let Some(t) = obj.get("type") {
        if !t.is_string() && !t.is_null() {
            return Err(invalid("outbound.type: wrong type (official decode error)"));
        }
    }
    let ty = get_str(obj, "type").ok_or_else(|| invalid("outbound missing type"))?;
    let (cleaned, problems) = crate::inout_validate::validate_inout(obj, &ty, false);
    // GEN-01: only http outbound ignores unknown fields
    // (option/simple.go custom decoder).
    let result = crate::with_inout_lenient_keys(ty == "http", || {
        parse_outbound_kind(&cleaned, index, default_tag)
    });
    crate::inout_validate::merge_problems(result, problems)
}

fn parse_outbound_kind(
    obj: &serde_json::Map<String, Value>,
    index: usize,
    default_tag: bool,
) -> Result<Outbound, ConfigError> {
    let ty = get_str(obj, "type").unwrap_or_default();
    let tag = if default_tag {
        tag_of(obj, index)
    } else {
        get_str(obj, "tag").unwrap_or_default()
    };
    let kind = match ty.as_str() {
        "direct" => {
            // option/direct.go DirectOutboundOptions: DialerOptions
            // + direct_domain_strategy + proxy_protocol.
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "direct_domain_strategy",
                "proxy_protocol",
                "override_address",
                "override_port",
            ];
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "direct outbound")?;
            let proxy_protocol = get_u16(obj, "proxy_protocol").unwrap_or(0);
            if ![0, 1, 2].contains(&proxy_protocol) {
                return Err(invalid(format!(
                    "direct outbound: unknown proxy_protocol: {proxy_protocol}"
                )));
            }
            // direct_domain_strategy selects the family for the
            // request domain, like domain_strategy for the server
            // domain (option/direct.go); merge it the same way.
            let mut direct_obj = obj.clone();
            if let Some(strategy) = get_str(obj, "direct_domain_strategy") {
                direct_obj
                    .entry("domain_strategy".to_string())
                    .or_insert(Value::String(strategy));
            }
            // option/direct.go: only non-zero override values
            // are rejected; empty keys decode as unset.
            if get_str(obj, "override_address").is_some_and(|v| !v.is_empty())
                || get_u16(obj, "override_port").is_some_and(|v| v != 0)
            {
                return Err(invalid(
                    "destination override fields in direct outbound are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use route options instead",
                ));
            }
            OutboundKind::Direct {
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(&direct_obj)?,
                proxy_protocol,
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
            // option/simple.go SOCKSOutboundOptions.
            let mut keys = vec![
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
                "udp_over_tcp",
                "inner_domain_resolver",
            ];
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "socks outbound")?;
            collect_unimpl(obj, "socks outbound", &[])?;
            let (udp_over_tcp_enabled, udp_over_tcp_version) = parse_udp_over_tcp_flag(obj);
            let version = get_str(obj, "version").unwrap_or_else(|| "5".into());
            if !matches!(version.as_str(), "4" | "4a" | "5") {
                return Err(invalid(format!(
                    "socks outbound: unknown version: {version}"
                )));
            }
            let (server, server_port) = server_of(obj, "socks outbound")?;
            OutboundKind::Socks {
                udp_over_tcp_enabled,
                udp_over_tcp_version,
                server,
                server_port,
                version,
                username: get_str(obj, "username"),
                password: get_str(obj, "password"),
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
                inner_domain_resolver: match obj.get("inner_domain_resolver") {
                    Some(v) if !v.is_null() => Some(parse_domain_resolver(v)?),
                    _ => None,
                },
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
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "shadowsocks outbound")?;
            let plugin = get_str(obj, "plugin").unwrap_or_default();
            let plugin_opts = get_str(obj, "plugin_opts").unwrap_or_default();
            if !plugin.is_empty() {
                // transport/sip003 CreatePlugin validation.
                match plugin.as_str() {
                    "obfs-local" | "v2ray-plugin" => {}
                    other => {
                        return Err(invalid(format!("plugin not found: {other}")));
                    }
                }
            }
            let (udp_over_tcp_enabled, udp_over_tcp_version) = parse_udp_over_tcp_flag(obj);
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
                udp_over_tcp_enabled,
                udp_over_tcp_version,
                plugin,
                plugin_opts,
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
            keys.extend(DIALER_EXTRA_KEYS);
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
            keys.extend(DIALER_EXTRA_KEYS);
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
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "trojan outbound")?;
            collect_unimpl(obj, "trojan outbound", &[])?;
            let (server, server_port) = server_of(obj, "trojan outbound")?;
            let (tls, transport) = parse_tls_transport(obj, "trojan outbound")?;
            OutboundKind::Trojan {
                server,
                server_port,
                password: get_str(obj, "password").unwrap_or_default(),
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
                "disable_reuse",
                "network",
                "tls",
            ];
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "anytls outbound")?;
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
            // protocol/anytls/outbound.go NewOutbound: tcp_fast_open
            // is rejected outright (beta.4), not applied.
            if get_bool(obj, "tcp_fast_open") {
                return Err(invalid(
                    "tcp_fast_open is not supported with anytls outbound",
                ));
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
                // OUT-09: official client_metadata is a plain
                // string (option/anytls.go) whose zero value is
                // the default since sing-box 1.13.16 /
                // 1.14.0-beta.5 — absent, null and explicit ""
                // all send an empty client= in the Settings
                // frame; a custom value is kept verbatim.
                // Wrong JSON types are GEN-02 decode errors
                // (inout_validate Str table).
                client_metadata: get_str(obj, "client_metadata").unwrap_or_default(),
                disable_reuse: get_bool(obj, "disable_reuse"),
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
            keys.extend(DIALER_EXTRA_KEYS);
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
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "hysteria2 outbound")?;
            // protocol/hysteria2/outbound.go NewOutbound: obfs password
            // required, unknown obfs type rejected. Gecko/realm/port
            // brutal-debug is unimplemented here; detour
            // rides the detour outbound's UDP relay.
            let realm = parse_hy2_realm(obj, "hysteria2 outbound")?;
            if let Some(realm) = &realm {
                realm.validate("hysteria2 outbound")?;
                // protocol/hysteria2/outbound.go
                // outboundTLSOptions + client.go realm checks.
                let has_server = get_str(obj, "server").is_some_and(|s| !s.is_empty())
                    || obj.get("server_port").and_then(Value::as_u64).unwrap_or(0) != 0
                    || !get_str_list(obj, "server_ports").is_empty();
                if has_server {
                    return Err(invalid(
                        "realm conflicts with server, server_port, and server_ports",
                    ));
                }
            }
            // bbr_profile: transport::bbr_profile sender
            // parameterized by the congestion_meta2 profile
            // values; brutal_debug enables its 2s debug log.
            let bbr_profile = get_str(obj, "bbr_profile").unwrap_or_default();
            match bbr_profile.as_str() {
                "" | "standard" | "conservative" | "aggressive" => {}
                other => {
                    return Err(invalid(format!("unsupported BBR profile: {other}")));
                }
            }
            let brutal_debug = get_bool(obj, "brutal_debug");
            let mut obfs_password = None;
            let (mut obfs_type, mut obfs_min_packet_size, mut obfs_max_packet_size) =
                (String::new(), 0i64, 0i64);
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
                obfs_type = get_str(obfs, "type").unwrap_or_default();
                obfs_min_packet_size = obfs
                    .get("min_packet_size")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                obfs_max_packet_size = obfs
                    .get("max_packet_size")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                match get_str(obfs, "type").as_deref() {
                    Some("salamander" | "gecko") => obfs_password = get_str(obfs, "password"),
                    other => {
                        return Err(invalid(format!(
                            "unknown obfs type: {}",
                            other.unwrap_or_default()
                        )));
                    }
                }
            }
            // sing-quic hysteria2 hop.go: hop_interval /
            // hop_interval_max must parse and be positive, and max
            // must not be below interval. Reject here instead of
            // silently falling back to the 30s default at dial.
            let hop_interval = get_str(obj, "hop_interval");
            let hop_interval_max = get_str(obj, "hop_interval_max");
            let hop = match &hop_interval {
                Some(v) => Some(parse_duration(v).filter(|d| !d.is_zero()).ok_or_else(|| {
                    invalid(format!("hysteria2 outbound: invalid hop_interval: {v}"))
                })?),
                None => None,
            };
            if let Some(v) = &hop_interval_max {
                let max = parse_duration(v).filter(|d| !d.is_zero()).ok_or_else(|| {
                    invalid(format!("hysteria2 outbound: invalid hop_interval_max: {v}"))
                })?;
                if let Some(hop) = hop {
                    if max < hop {
                        return Err(invalid(
                            "hysteria2 outbound: hop_interval_max must not be less than hop_interval",
                        ));
                    }
                }
            }
            let up_mbps = obj.get("up_mbps").and_then(Value::as_i64).unwrap_or(0);
            let down_mbps = obj.get("down_mbps").and_then(Value::as_i64).unwrap_or(0);
            if up_mbps < 0 || down_mbps < 0 {
                return Err(invalid(
                    "hysteria2 outbound: up_mbps/down_mbps must not be negative",
                ));
            }
            // Realm mode: no server; TLS server name defaults
            // to the realm server_url hostname
            // (outboundTLSOptions).
            let (server, server_port) = if let Some(realm) = &realm {
                let host = realm
                    .server_url
                    .split_once("://")
                    .map(|(_, rest)| rest)
                    .unwrap_or(&realm.server_url)
                    .split(['/', ':'])
                    .next()
                    .unwrap_or_default()
                    .trim_matches(['[', ']'])
                    .to_string();
                if host.is_empty() {
                    return Err(invalid("missing host in realm server_url"));
                }
                (host, 0)
            } else {
                server_of(obj, "hysteria2 outbound")?
            };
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
                realm,
                obfs_type,
                obfs_min_packet_size,
                obfs_max_packet_size,
                server_ports: get_str_list(obj, "server_ports"),
                hop_interval,
                hop_interval_max,
                bbr_profile,
                brutal_debug,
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
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "tuic outbound")?;
            collect_unimpl(obj, "tuic outbound", &[])?;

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
            // sing-quic tuic/client.go NewClient congestion switch
            // (cubic/new_reno/bbr; quinn congestion factories).
            let congestion_control = get_str(obj, "congestion_control").unwrap_or_default();
            match congestion_control.as_str() {
                "" | "cubic" | "new_reno" | "bbr" => {}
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
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "ssh outbound")?;
            collect_unimpl(obj, "ssh outbound", &[])?;
            // protocol/ssh/outbound.go NewOutbound: server_port 0 -> 22,
            // user "" -> "root" (applied in core ssh.rs).
            let server = get_str(obj, "server").unwrap_or_default();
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
                "del_host",
                "version",
                "disable_version_fallback",
                "connection_rotation_interval",
                "h3_congestion_control",
                "udp_fast_open",
                "tls",
                "network",
            ];
            keys.extend(QUIC_KEYS);
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "http outbound")?;
            // transport/http/client.go ResolveVersion: version 0
            // with path or Host header resolves to 1, else 2.
            // Resolved >= 2 rejects path/Host; version 3 requires
            // TLS; version 2 + disable_version_fallback without
            // TLS errors "HTTP/2 requires TLS" (client_h2.go).
            // Flattened option variants (option/http.go): v1
            // takes no HTTP2/QUIC fields, v0/2 take HTTP2Options
            // only (no initial_packet_size /
            // disable_path_mtu_discovery), v3 takes QUICOptions.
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
            let del_host = get_bool(obj, "del_host");
            if host_header && !path.is_empty() && !del_host {
                return Err(invalid(
                    "Host header and path are not allowed at the same time",
                ));
            }
            // del_host (SBR extension) is an HTTP/1 request-line
            // shaping option like path/Host: it resolves version
            // 0 to 1 and is an explicit error with version >= 2
            // instead of being silently ignored on h2/h3.
            let resolved = if version != 0 {
                version
            } else if !path.is_empty() || host_header || del_host {
                1
            } else {
                2
            };
            if resolved >= 2 && (!path.is_empty() || host_header || del_host) {
                return Err(invalid(
                    "path, Host header and del_host are only supported by HTTP/1",
                ));
            }
            let tls = parse_tls(obj, "http outbound")?;
            let tls_enabled = tls.as_ref().is_some_and(|t| t.enabled);
            if version == 3 && !tls_enabled {
                return Err(invalid("http outbound: tls required"));
            }
            let disable_version_fallback = get_bool(obj, "disable_version_fallback");
            if resolved == 2 && disable_version_fallback && !tls_enabled {
                return Err(invalid("http outbound: HTTP/2 requires TLS"));
            }
            let present = |k: &str| {
                obj.get(k).is_some_and(|v| {
                    !v.is_null() && v != &Value::Bool(false) && v != &Value::from(0)
                })
            };
            let disallowed: &[&str] = match version {
                1 => QUIC_KEYS,
                3 => &[],
                _ => &["initial_packet_size", "disable_path_mtu_discovery"],
            };
            let bad: Vec<&str> = disallowed.iter().copied().filter(|k| present(k)).collect();
            if !bad.is_empty() {
                return Err(invalid(format!(
                    "http outbound: fields not allowed for version {version}: {}",
                    bad.join(", ")
                )));
            }
            let udp_fast_open = get_bool(obj, "udp_fast_open");
            let h3_congestion_control = get_str(obj, "h3_congestion_control").unwrap_or_default();
            if obj.contains_key("h3_congestion_control") {
                if !matches!(h3_congestion_control.as_str(), "new_reno" | "cubic" | "bbr") {
                    return Err(invalid(format!(
                        "unknown h3_congestion_control: {h3_congestion_control}"
                    )));
                }
                if version != 3 {
                    return Err(invalid("h3_congestion_control requires HTTP version 3"));
                }
            }
            let connection_rotation_interval =
                crate::parse_duration_field(obj, "connection_rotation_interval", "http outbound")?;
            // option/http.go unmarshalVersionOptions: raw
            // version 1 rejects a non-zero rotation interval
            // (version 0 resolving to HTTP/1 via path/Host is
            // accepted upstream and the interval stays inert).
            if version == 1
                && connection_rotation_interval
                    .as_deref()
                    .and_then(crate::parse_duration)
                    .is_some_and(|d| !d.is_zero())
            {
                return Err(invalid(
                    "connection_rotation_interval requires HTTP/2 or HTTP/3",
                ));
            }
            collect_unimpl(obj, "http outbound", &[])?;
            let (server, server_port) = server_of(obj, "http outbound")?;
            OutboundKind::Http {
                server,
                server_port,
                username: get_str(obj, "username").unwrap_or_default(),
                password: get_str(obj, "password").unwrap_or_default(),
                path,
                headers,
                version,
                disable_version_fallback,
                udp_fast_open,
                del_host,
                connection_rotation_interval,
                h3_congestion_control,
                quic: parse_quic(obj, "http outbound")?,
                tls,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }

        "naive" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "username",
                "password",
                "insecure_concurrency",
                "extra_headers",
                "stream_receive_window",
                "connection_receive_window",
                "connection_rotation_interval",
                "udp_over_tcp",
                "quic",
                "quic_congestion_control",
                "quic_session_receive_window",
                "tls",
                "network",
            ];
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "naive outbound")?;
            collect_unimpl(obj, "naive outbound", &[])?;
            // protocol/naive/outbound.go NewOutbound TLS restrictions
            // (cronet client): tls required, no disable_sni/insecure/
            // alpn/min/max version/cipher_suites/curve_preferences/
            // client cert/key/fragment/kernel tls/utls/reality.
            let tls = parse_tls(obj, "naive outbound")?;
            let tls_ref = tls.as_ref().filter(|t| t.enabled).ok_or_else(|| {
                invalid("naive outbound: tls required (protocol/naive/outbound.go ErrTLSRequired)")
            })?;
            let mut bad_tls = Vec::new();
            if tls_ref.disable_sni {
                bad_tls.push("disable_sni is not supported on naive outbound");
            }
            if tls_ref.insecure {
                bad_tls.push("insecure is not supported on naive outbound");
            }
            if !tls_ref.alpn.is_empty() {
                bad_tls.push("alpn is not supported on naive outbound");
            }
            if !tls_ref.min_version.is_empty() {
                bad_tls.push("min_version is not supported on naive outbound");
            }
            if !tls_ref.max_version.is_empty() {
                bad_tls.push("max_version is not supported on naive outbound");
            }
            if !tls_ref.cipher_suites.is_empty() {
                bad_tls.push("cipher_suites is not supported on naive outbound");
            }
            if !tls_ref.curve_preferences.is_empty() {
                bad_tls.push("curve_preferences is not supported on naive outbound");
            }
            if !tls_ref.client_certificate.is_empty() || !tls_ref.client_certificate_path.is_empty()
            {
                bad_tls.push("client_certificate is not supported on naive outbound");
            }
            if !tls_ref.client_key.is_empty() || !tls_ref.client_key_path.is_empty() {
                bad_tls.push("client_key is not supported on naive outbound");
            }
            if tls_ref.fragment || tls_ref.record_fragment || tls_ref.disorder_fragment {
                bad_tls.push("fragment is not supported on naive outbound");
            }
            if tls_ref.kernel_tx || tls_ref.kernel_rx {
                bad_tls.push("kernel TLS is not supported on naive outbound");
            }
            if tls_ref.utls.as_ref().is_some_and(|u| u.enabled) {
                bad_tls.push("uTLS is not supported on naive outbound");
            }
            if tls_ref.reality.as_ref().is_some_and(|r| r.enabled) {
                bad_tls.push("reality is not supported on naive outbound");
            }
            if !bad_tls.is_empty() {
                return Err(invalid(bad_tls.join("; ")));
            }
            let quic_congestion_control =
                get_str(obj, "quic_congestion_control").unwrap_or_default();
            if !["", "bbr", "bbr2", "cubic", "reno"].contains(&quic_congestion_control.as_str()) {
                return Err(invalid(format!(
                    "unknown quic congestion control: {quic_congestion_control}"
                )));
            }
            let (uot_enabled, uot_version) = parse_udp_over_tcp(obj, "naive outbound")?;
            let extra_headers = match obj.get("extra_headers") {
                None => Vec::new(),
                Some(_) => {
                    let mut wrapper = obj.clone();
                    wrapper.insert("headers".into(), obj.get("extra_headers").cloned().unwrap());
                    parse_headers(&wrapper, "naive outbound")?
                }
            };
            let window = |field: &str| -> Result<Option<u64>, ConfigError> {
                match obj.get(field) {
                    None => Ok(None),
                    // Go/reF1nd: explicit 0 means unset.
                    Some(v) => parse_memory_bytes(v)
                        .map(|n| (n > 0).then_some(n))
                        .ok_or_else(|| invalid(format!("naive outbound: invalid {field}"))),
                }
            };
            let (server, server_port) = server_of(obj, "naive outbound")?;
            OutboundKind::Naive {
                server,
                server_port,
                username: get_str(obj, "username").unwrap_or_default(),
                password: get_str(obj, "password").unwrap_or_default(),
                insecure_concurrency: obj
                    .get("insecure_concurrency")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                extra_headers,
                stream_receive_window: window("stream_receive_window")?,
                connection_receive_window: window("connection_receive_window")?,
                connection_rotation_interval: crate::parse_duration_field(
                    obj,
                    "connection_rotation_interval",
                    "naive outbound",
                )?,
                udp_over_tcp_enabled: uot_enabled,
                udp_over_tcp_version: uot_version,
                quic: get_bool(obj, "quic"),
                quic_congestion_control,
                quic_session_receive_window: window("quic_session_receive_window")?,
                tls,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "snell" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "version",
                "psk",
                "userkey",
                "reuse",
                "network",
                "obfs_mode",
                "obfs_host",
                "mode",
                "quic_proxy_mode",
            ];
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "snell outbound")?;
            collect_unimpl(obj, "snell outbound", &[])?;
            // SBR protocol/snell/outbound.go NewOutbound validation
            // (official option/snell.go is version 4/6 only; SBR
            // extends outbound to 1-6).
            let version = obj.get("version").and_then(Value::as_i64).unwrap_or(0);
            if version == 0 {
                return Err(invalid("snell: missing version"));
            }
            if !(1..=6).contains(&version) {
                return Err(invalid(format!("snell: unsupported version: {version}")));
            }
            let psk = get_str(obj, "psk").unwrap_or_default();
            if psk.is_empty() {
                return Err(invalid("snell: psk is required"));
            }
            if version == 6 && !(12..=255).contains(&psk.len()) {
                return Err(invalid(
                    "snell: psk length must be between 12 and 255 bytes",
                ));
            }
            let reuse = get_bool(obj, "reuse");
            if reuse && version <= 3 {
                return Err(invalid("snell: reuse requires version 4 or above"));
            }
            let obfs_mode = get_str(obj, "obfs_mode").unwrap_or_default();
            // option/snell.go: v1-3 obfs none|http|tls,
            // v4/v5 none|http, v6 no obfs.
            let obfs_ok = match version {
                1..=3 => ["", "none", "http", "tls"].contains(&obfs_mode.as_str()),
                4..=5 => ["", "none", "http"].contains(&obfs_mode.as_str()),
                _ => obfs_mode.is_empty() || obfs_mode == "none",
            };
            if !obfs_ok {
                // protocol/snell/outbound.go
                // validateSnellOutboundObfs: v4/v5 tls gets the
                // dedicated ShadowTLS hint (OUT-11).
                if matches!(version, 4 | 5) && obfs_mode == "tls" {
                    return Err(invalid(format!(
                        "snell: TLS obfs is unsupported for version {version}; use ShadowTLS instead"
                    )));
                }
                return Err(invalid(format!(
                    "snell: unsupported obfs mode for version {version}: {obfs_mode}"
                )));
            }
            let mode = get_str(obj, "mode").unwrap_or_default();
            if version == 6 {
                if !["", "default", "unshaped", "unsafe-raw"].contains(&mode.as_str()) {
                    return Err(invalid(format!("snell: unknown v6 mode: {mode}")));
                }
            } else if !mode.is_empty() {
                return Err(invalid("snell outbound: mode is only valid for version 6"));
            }
            let quic_proxy_mode = get_bool(obj, "quic_proxy_mode");
            if quic_proxy_mode && version != 6 {
                return Err(invalid(
                    "snell outbound: quic_proxy_mode is only valid for version 6",
                ));
            }
            let userkey = get_str(obj, "userkey").unwrap_or_default();
            if userkey.len() > 255 {
                return Err(invalid("snell: user key too long"));
            }
            if get_str_list(obj, "network").iter().any(|n| n == "udp") && version < 3 {
                return Err(invalid("snell: UDP requires version 3 or above"));
            }
            let (server, server_port) = server_of(obj, "snell outbound")?;
            OutboundKind::Snell {
                server,
                server_port,
                version,
                psk,
                userkey,
                reuse,
                obfs_mode,
                obfs_host: get_str(obj, "obfs_host").unwrap_or_default(),
                mode,
                quic_proxy_mode,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "hysteria" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "server_ports",
                "hop_interval",
                "up",
                "up_mbps",
                "down",
                "down_mbps",
                "obfs",
                "auth",
                "auth_str",
                "recv_window_conn",
                "recv_window",
                "disable_mtu_discovery",
                "network",
                "tls",
            ];
            keys.extend(QUIC_KEYS);
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "hysteria outbound")?;
            collect_unimpl(obj, "hysteria outbound", &[])?;

            if let Some(hop) = get_str(obj, "hop_interval") {
                if parse_duration(&hop).is_none_or(|d| d.is_zero()) {
                    return Err(invalid(format!(
                        "hysteria outbound: invalid hop_interval: {hop}"
                    )));
                }
            }
            // protocol/hysteria/outbound.go: auth_str wins over auth
            // (base64 []byte); up/down (NetworkBytesCompat) win over
            // up_mbps/down_mbps (MbpsToBps = 125000).
            let auth = match get_str(obj, "auth_str").filter(|a| !a.is_empty()) {
                Some(a) => a,
                None => match get_str(obj, "auth") {
                    Some(encoded) => base64_decode_flexible(&encoded)
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .ok_or_else(|| invalid("hysteria outbound: invalid auth base64"))?,
                    None => String::new(),
                },
            };
            let rate = |field: &str, mbps_field: &str| -> Result<u64, ConfigError> {
                // protocol/hysteria/outbound.go: up/down win only
                // when > 0; an explicit 0 falls back to *_mbps.
                if let Some(v) = obj.get(field) {
                    let parsed = parse_network_bytes(v)
                        .ok_or_else(|| invalid(format!("hysteria outbound: invalid {field}")))?;
                    if parsed > 0 {
                        return Ok(parsed);
                    }
                }
                let mbps = obj.get(mbps_field).and_then(Value::as_i64).unwrap_or(0);
                if mbps < 0 {
                    return Err(invalid(format!(
                        "hysteria outbound: {mbps_field} must not be negative"
                    )));
                }
                Ok(mbps as u64 * 125_000)
            };
            let send_bps = rate("up", "up_mbps")?;
            let receive_bps = rate("down", "down_mbps")?;
            // sing-quic hysteria/client.go NewClient speed checks.
            if send_bps == 0 {
                return Err(invalid("missing upload speed"));
            }
            if send_bps < 16384 {
                return Err(invalid("invalid upload speed"));
            }
            if receive_bps == 0 {
                return Err(invalid("missing download speed"));
            }
            if receive_bps < 16384 {
                return Err(invalid("invalid download speed"));
            }
            let server_ports = get_str_list(obj, "server_ports");
            for range in &server_ports {
                // sing-quic hysteria/client.go ParsePorts.
                let Some((start, end)) = range.split_once(':') else {
                    return Err(invalid(format!("bad port range: {range}")));
                };
                if !start.is_empty() && start.parse::<u16>().is_err() {
                    return Err(invalid(format!("bad port range: {range}")));
                }
                if !end.is_empty() && end.parse::<u16>().is_err() {
                    return Err(invalid(format!("bad port range: {range}")));
                }
            }
            let (server, server_port) = server_of(obj, "hysteria outbound")?;
            let tls = parse_tls(obj, "hysteria outbound")?;
            if !tls.as_ref().is_some_and(|t| t.enabled) {
                return Err(invalid("hysteria outbound: tls required"));
            }
            // protocol/hysteria/quic.go buildOutboundQUICOptions:
            // deprecated recv_window_conn/recv_window/
            // disable_mtu_discovery fill unset QUIC fields.
            let mut quic = parse_quic(obj, "hysteria outbound")?;
            if quic.connection_receive_window.is_none() {
                quic.connection_receive_window = obj
                    .get("recv_window_conn")
                    .and_then(Value::as_u64)
                    .filter(|v| *v > 0);
            }
            if quic.stream_receive_window.is_none() {
                quic.stream_receive_window = obj
                    .get("recv_window")
                    .and_then(Value::as_u64)
                    .filter(|v| *v > 0);
            }
            if !quic.disable_path_mtu_discovery {
                quic.disable_path_mtu_discovery = get_bool(obj, "disable_mtu_discovery");
            }
            OutboundKind::Hysteria {
                server,
                server_port,
                server_ports,
                hop_interval: get_str(obj, "hop_interval"),
                send_bps,
                receive_bps,
                obfs: get_str(obj, "obfs").unwrap_or_default(),
                auth,
                tls,
                quic,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "cns" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "server",
                "server_port",
                "key",
                "password",
                "flag",
                "network",
                "headers",
            ];
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "cns outbound")?;
            collect_unimpl(obj, "cns outbound", &[])?;
            let (server, server_port) = server_of(obj, "cns outbound")?;
            if server.is_empty() || server_port == 0 {
                return Err(invalid("invalid CNS server"));
            }
            OutboundKind::Cns {
                server,
                server_port,
                key: get_str(obj, "key").unwrap_or_default(),
                password: get_str(obj, "password").unwrap_or_default(),
                flag: get_str(obj, "flag").unwrap_or_default(),
                headers: parse_headers(obj, "cns outbound")?,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "tor" => {
            let mut keys = vec![
                "type",
                "tag",
                "detour",
                "domain_resolver",
                "executable_path",
                "extra_args",
                "data_directory",
                "torrc",
                "network",
            ];
            keys.extend(DIALER_EXTRA_KEYS);
            check_keys(obj, &keys, "tor outbound")?;
            collect_unimpl(obj, "tor outbound", &[])?;
            let torrc = match obj.get("torrc") {
                None => Vec::new(),
                Some(v) => {
                    let map = obj_of(v, "tor outbound torrc")?;
                    let mut out = Vec::new();
                    for (k, value) in map {
                        let value = value.as_str().ok_or_else(|| {
                            invalid(format!(
                                "tor outbound: torrc value for {k} must be a string"
                            ))
                        })?;
                        out.push((k.clone(), value.to_string()));
                    }
                    out
                }
            };
            OutboundKind::Tor {
                executable_path: get_str(obj, "executable_path").unwrap_or_default(),
                extra_args: get_str_list(obj, "extra_args"),
                data_directory: get_str(obj, "data_directory").unwrap_or_default(),
                torrc,
                detour: get_str(obj, "detour"),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "bridge" => {
            check_keys(
                obj,
                &[
                    "type",
                    "tag",
                    "interface",
                    "bridge_name",
                    "iproute2_table_index",
                    "iproute2_rule_index",
                    "domain_resolver",
                ],
                "bridge outbound",
            )?;
            OutboundKind::Bridge {
                interface: get_str(obj, "interface").unwrap_or_default(),
                bridge_name: get_str(obj, "bridge_name").unwrap_or_default(),
                iproute2_table_index: obj
                    .get("iproute2_table_index")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                iproute2_rule_index: obj
                    .get("iproute2_rule_index")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                domain_resolver: opt_resolver(obj)?,
            }
        }
        "shadowsocksr" => {
            // include/registry.go: registered only to reject with
            // this message (removed in sing-box 1.6.0).
            return Err(invalid(
                "ShadowsocksR is deprecated and removed in sing-box 1.6.0",
            ));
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
            // SBR option/group.go URLTestFallbackOptions
            // {enabled, max_delay}; protocol/group/urltest.go
            // NewURLTest only reads max_delay when enabled.
            let (fallback_enabled, fallback_max_delay) = match obj.get("fallback") {
                None => (false, None),
                Some(f) => {
                    let f = obj_of(f, "urltest outbound fallback")?;
                    check_keys(f, &["enabled", "max_delay"], "urltest outbound fallback")?;
                    let max_delay = get_str(f, "max_delay").filter(|v| !v.is_empty());
                    if let Some(v) = &max_delay {
                        if parse_duration(v).is_none() {
                            return Err(invalid(format!(
                                "urltest outbound: invalid fallback.max_delay: {v}"
                            )));
                        }
                    }
                    (get_bool(f, "enabled"), max_delay)
                }
            };
            OutboundKind::UrlTest {
                outbounds: get_str_list(obj, "outbounds"),
                url: get_str(obj, "url"),
                interval: get_str(obj, "interval"),
                tolerance: get_u16(obj, "tolerance"),
                idle_timeout: get_str(obj, "idle_timeout"),
                interrupt_exist_connections: get_bool(obj, "interrupt_exist_connections"),
                fallback_enabled,
                fallback_max_delay,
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
            // SBR protocol/group/loadbalance.go NewLoadBalance:
            // strategy defaults to round-robin, unknown strategy is
            // "load-balance strategy not found: <strategy>".
            let strategy = get_str(obj, "strategy").filter(|v| !v.is_empty());
            match strategy.as_deref() {
                None | Some("round-robin" | "consistent-hashing" | "sticky-sessions") => {}
                Some(other) => {
                    return Err(invalid(format!("load-balance strategy not found: {other}")));
                }
            }
            // NewLoadBalanceGroup: interval default 3m, idle_timeout
            // default 30m, interval > idle_timeout is an error;
            // ttl default 10m (sticky-sessions lifetime).
            let dur = |k: &str| -> Result<Option<String>, ConfigError> {
                let v = get_str(obj, k).filter(|v| !v.is_empty());
                if let Some(v) = &v {
                    if parse_duration(v).is_none() {
                        return Err(invalid(format!("loadbalance outbound: invalid {k}: {v}")));
                    }
                }
                Ok(v)
            };
            let interval = dur("interval")?;
            let idle_timeout = dur("idle_timeout")?;
            let ttl = dur("ttl")?;
            let interval_d = interval
                .as_deref()
                .and_then(parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(std::time::Duration::from_secs(180));
            let idle_d = idle_timeout
                .as_deref()
                .and_then(parse_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(std::time::Duration::from_secs(1800));
            if interval_d > idle_d {
                return Err(invalid("interval must be less or equal than idle_timeout"));
            }
            OutboundKind::LoadBalance {
                outbounds: get_str_list(obj, "outbounds"),
                strategy,
                url: get_str(obj, "url"),
                interval,
                idle_timeout,
                ttl,
                group: parse_group_providers(obj, "loadbalance outbound")?,
            }
        }
        "dns" => {
            return Err(invalid(
                "dns outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use rule actions instead",
            ));
        }
        "wireguard" => {
            return Err(invalid(
                "WireGuard outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use WireGuard endpoint instead",
            ));
        }
        "tailcat" => {
            return Err(invalid(
                "tailcat outbound is unimplemented: tailcat is a control-plane-free DERP/disco/WireGuard mesh node (protocol/tailscale/tailcat_*.go), which the tsnet sidecar cannot provide (tsnet requires a control server); use a tailscale endpoint instead",
            ));
        }
        other => return Err(invalid(format!("unknown outbound type: {other}"))),
    };
    // NetworkList exists only on these outbound types
    // (option/*.go); elsewhere `network` is an unknown field
    // and ignored. Values are tcp/udp only.
    let network = if matches!(
        ty.as_str(),
        "socks"
            | "shadowsocks"
            | "vless"
            | "vmess"
            | "trojan"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "snell"
            | "cns"
    ) {
        get_str_list(obj, "network")
    } else {
        Vec::new()
    };
    for n in &network {
        if !["tcp", "udp"].contains(&n.as_str()) {
            return Err(invalid(format!("unknown network: {n}")));
        }
    }
    let mut dialer = parse_dialer_options(obj, &format!("{ty} outbound"))?;
    if ty == "direct" {
        // Direct outbound sets UDPFragmentDefault (OUT-22).
        dialer.udp_fragment_default = true;
    }
    if matches!(
        ty.as_str(),
        "block" | "pass" | "bridge" | "selector" | "urltest" | "loadbalance"
    ) {
        // No DialerOptions on these types; unknown dialer
        // fields are ignored, not applied.
        dialer = platform::DialerOptions::default();
    }
    Ok(Outbound {
        tag,
        kind,
        network,
        dialer,
    })
}

#[cfg(test)]
mod protocol_parity_tests {
    use super::*;

    fn parse_one(json: &str) -> Result<Outbound, ConfigError> {
        let value: Value = serde_json::from_str(json).unwrap();
        parse_outbound(&value, 0)
    }

    #[test]
    fn anytls_tcp_fast_open_rejected() {
        // protocol/anytls/outbound.go NewOutbound (beta.4).
        let error = parse_one(
            r#"{"type":"anytls","server":"127.0.0.1","server_port":443,"password":"x","tcp_fast_open":true,"tls":{"enabled":true,"insecure":true}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("tcp_fast_open is not supported with anytls outbound"),
            "{error}"
        );
        parse_one(
            r#"{"type":"anytls","server":"127.0.0.1","server_port":443,"password":"x","tls":{"enabled":true,"insecure":true}}"#,
        )
        .unwrap();
    }

    #[test]
    fn trojan_password_optional() {
        // protocol/trojan/outbound.go: key is sha224(password),
        // empty password is a valid (if weak) configuration.
        let outbound =
            parse_one(r#"{"type":"trojan","server":"127.0.0.1","server_port":443}"#).unwrap();
        assert!(matches!(
            outbound.kind,
            OutboundKind::Trojan { password, .. } if password.is_empty()
        ));
    }

    #[test]
    fn hysteria_zero_up_falls_back_to_mbps() {
        // protocol/hysteria/outbound.go: up wins only when > 0.
        let outbound = parse_one(
            r#"{"type":"hysteria","server":"127.0.0.1","server_port":443,"up":0,"up_mbps":10,"down":0,"down_mbps":20,"tls":{"enabled":true,"insecure":true}}"#,
        )
        .unwrap();
        assert!(matches!(
            outbound.kind,
            OutboundKind::Hysteria {
                send_bps: 1_250_000,
                receive_bps: 2_500_000,
                ..
            }
        ));
    }
}
