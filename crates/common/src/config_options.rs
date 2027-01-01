//! Top-level config declarations: Options, inbounds,
//! outbounds, providers, services, experimental
//! (option/options.go and per-area option files).
//! Sunk from option (Builder convergence B8): every
//! domain consumes the stable types from common; option
//! parses JSON into them and re-exports the old paths.
//! Provider override application (provider/parser
//! overrideOutbounds) lives here with the types.

use crate::*;

#[derive(Debug, Clone)]
pub struct Outbound {
    pub tag: String,
    pub kind: OutboundKind,
    /// DialerOptions.network restriction (option/outbound.go);
    /// empty = all networks the outbound supports.
    pub network: Vec<String>,
    /// AbstractDialerOptions socket fields.
    pub dialer: DialerOptions,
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
            OutboundKind::Tailcat(_) => "tailcat",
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
            OutboundKind::Tailcat(options) => &options.detour,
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

/// Local VMess endpoint policy. This is not a request bit or a negotiated value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VmessLengthMode {
    /// Explicit fallback for older peers that authenticate response lengths with response parameters.
    Legacy,
    /// By default, use request parameters in both directions as in sing-box 1.15.0-beta.6.
    #[default]
    Beta6,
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
        authenticated_length_mode: VmessLengthMode,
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
        /// this old. Unset/0/non-positive is the cronet
        /// platform default (Android 10m, other 30m), not
        /// "never" — see proto naive resolve function.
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
    /// option/tailcat.go TailcatOutboundOptions
    /// (protocol/tailscale/tailcat_outbound.go).
    Tailcat(Box<TailcatOutboundOptions>),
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
#[derive(Debug, Clone)]
pub struct Provider {
    pub tag: String,
    pub kind: ProviderKind,
}

impl Provider {
    /// Official type name (`constant/provider.go`):
    /// provider/inline|local|remote[<tag>] logger (provider/*).
    pub fn type_name(&self) -> &'static str {
        match &self.kind {
            ProviderKind::Inline { .. } => "inline",
            ProviderKind::Local { .. } => "local",
            ProviderKind::Remote { .. } => "remote",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ProviderKind {
    Local {
        path: String,
        health_check: HealthCheck,
        overrides: ProviderOverrides,
    },
    Remote {
        url: String,
        path: Option<String>,
        initial_path: Option<String>,
        user_agent: Option<String>,
        update_interval: Option<String>,
        exclude: Option<String>,
        include: Option<String>,
        health_check: HealthCheck,
        overrides: ProviderOverrides,
        download_detour: Option<String>,
        /// option/provider.go ProviderRemoteOptions.HTTPClient:
        /// tag reference or inline client; None = route default.
        http_client: Option<HttpClientRef>,
    },
    Inline {
        outbounds: Vec<Outbound>,
        endpoints: Vec<Endpoint>,
        health_check: HealthCheck,
    },
}

/// `option/provider.go` ProviderHealthCheckOptions. Defaults applied in
/// core (adapter/provider/adapter.go NewAdapter: timeout 3s, interval
/// 10m with 1m minimum).
#[derive(Debug, Clone, Default)]
pub struct HealthCheck {
    pub enabled: bool,
    pub url: Option<String>,
    pub interval: Option<String>,
    pub timeout: Option<String>,
}

/// override_dialer/override_tls/override_anytls
/// (`option/provider.go` OverrideDialerOptions/OverrideTLSOptions/
/// OverrideAnyTLSOptions), pointer semantics throughout: only
/// fields present in the override object replace node values.
/// override_tls is implemented field-wise (provider/parser/
/// parser.go overrideTLSOption). kernel_tx/kernel_rx apply to the
/// node TLS options and are honored/rejected by the transport
/// kTLS dispatch like a directly configured field.
#[derive(Debug, Clone, Default)]
pub struct ProviderOverrides {
    pub dialer_detour: Option<String>,
    pub dialer_domain_resolver: Option<DomainResolver>,
    /// override_dialer.domain_strategy (deprecated, migrated to
    /// domain resolver strategy on each node).
    pub dialer_domain_strategy: Option<String>,
    pub dialer_options: DialerOptions,
    pub dialer_keys: Vec<String>,
    pub tls_enabled: Option<bool>,
    pub tls_disable_sni: Option<bool>,
    pub tls_server_name: Option<String>,
    pub tls_certificate_server_name: Option<String>,
    pub tls_insecure: Option<bool>,
    pub tls_alpn: Option<Vec<String>>,
    pub tls_min_version: Option<String>,
    pub tls_max_version: Option<String>,
    pub tls_cipher_suites: Option<Vec<String>>,
    pub tls_curve_preferences: Option<Vec<String>>,
    pub tls_certificate: Option<Vec<String>>,
    pub tls_certificate_path: Option<String>,
    pub tls_certificate_public_key_sha256: Option<Vec<String>>,
    pub tls_client_certificate: Option<Vec<String>>,
    pub tls_client_certificate_path: Option<String>,
    pub tls_client_key: Option<Vec<String>>,
    pub tls_client_key_path: Option<String>,
    pub tls_certificate_pin_sha256: Option<String>,
    /// override_tls.fragment (+ legacy record_fragment merged
    /// per option/provider.go OverrideTLSOptions unmarshal):
    /// a present pointer replaces the node's fragment method
    /// wholesale, Disabled included.
    pub tls_fragment: Option<TlsFragmentOverride>,
    pub tls_fragment_fallback_delay: Option<String>,
    pub tls_kernel_tx: Option<bool>,
    pub tls_kernel_rx: Option<bool>,
    /// override_tls.utls (OverrideUTLSOptions): field-wise merge.
    pub tls_utls: Option<UtlsOverride>,
    /// override_tls.reality (OverrideRealityOptions).
    pub tls_reality: Option<RealityOverride>,
    /// override_tls.ech (OverrideECHOptions).
    pub tls_ech: Option<EchOverride>,
    pub anytls_client_metadata: Option<String>,
    pub anytls_disable_reuse: Option<bool>,
    /// override_endpoint.on_demand (OverrideEndpointOptions).
    pub endpoint_on_demand: Option<bool>,
}

/// option/provider.go OverrideUTLSOptions (pointer fields: only set
/// fields override the node's tls.utls).
#[derive(Debug, Clone, Default)]
pub struct UtlsOverride {
    pub enabled: Option<bool>,
    pub fingerprint: Option<String>,
}

/// option/provider.go OverrideRealityOptions.
#[derive(Debug, Clone, Default)]
pub struct RealityOverride {
    pub enabled: Option<bool>,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
}

/// option/provider.go OverrideECHOptions. Note it has no
/// query_server_name (that is node tls.ech only); setting it
/// in override_tls.ech is an unknown-field error, as upstream.
#[derive(Debug, Clone, Default)]
pub struct EchOverride {
    pub enabled: Option<bool>,
    pub config: Option<Vec<String>>,
    pub config_path: Option<String>,
    pub pq_signature_schemes_enabled: Option<bool>,
    pub dynamic_record_sizing_disabled: Option<bool>,
}

/// option/tls.go TLSFragment method as an override pointer
/// value ("" / "segment" / "disorder" / "record").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsFragmentOverride {
    Disabled,
    Segment,
    Disorder,
    Record,
}

pub fn outbound_detour(kind: &OutboundKind) -> Option<&str> {
    match kind {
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
        | OutboundKind::Tor { detour, .. } => detour.as_deref(),
        OutboundKind::Tailcat(options) => options.detour.as_deref(),
        _ => None,
    }
}

pub fn set_outbound_detour(kind: &mut OutboundKind, value: Option<String>) {
    match kind {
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
        | OutboundKind::Tor { detour, .. } => *detour = value,
        OutboundKind::Tailcat(options) => options.detour = value,
        _ => {}
    }
}

/// provider/parser/parser.go overrideOutbounds + overrideDialerOption +
/// overrideTLSOption (supported subset): internal detours are prefixed
/// with `<provider>/`, external detours are cleared, override detour
/// only fills an empty one.
/// Mutable domain_resolver slot of a dialer outbound, if it has
/// one (groups/block/pass/bridge do not).
pub fn outbound_domain_resolver_mut(
    kind: &mut OutboundKind,
) -> Option<&mut Option<DomainResolver>> {
    match kind {
        OutboundKind::Direct {
            domain_resolver, ..
        }
        | OutboundKind::Socks {
            domain_resolver, ..
        }
        | OutboundKind::Shadowsocks {
            domain_resolver, ..
        }
        | OutboundKind::Vless {
            domain_resolver, ..
        }
        | OutboundKind::Vmess {
            domain_resolver, ..
        }
        | OutboundKind::Trojan {
            domain_resolver, ..
        }
        | OutboundKind::AnyTls {
            domain_resolver, ..
        }
        | OutboundKind::ShadowTls {
            domain_resolver, ..
        }
        | OutboundKind::Hysteria2 {
            domain_resolver, ..
        }
        | OutboundKind::Tuic {
            domain_resolver, ..
        }
        | OutboundKind::Ssh {
            domain_resolver, ..
        }
        | OutboundKind::Http {
            domain_resolver, ..
        }
        | OutboundKind::Naive {
            domain_resolver, ..
        }
        | OutboundKind::Snell {
            domain_resolver, ..
        }
        | OutboundKind::Hysteria {
            domain_resolver, ..
        }
        | OutboundKind::Cns {
            domain_resolver, ..
        }
        | OutboundKind::Tor {
            domain_resolver, ..
        } => Some(domain_resolver),
        OutboundKind::Tailcat(options) => Some(&mut options.domain_resolver),
        _ => None,
    }
}

pub fn apply_provider_overrides(
    outbound: &mut Outbound,
    provider_tag: &str,
    node_tags: &[String],
    overrides: &ProviderOverrides,
) {
    // override_dialer socket fields: pointer semantics, only
    // keys present in the override object replace node values.
    {
        let o = &overrides.dialer_options;
        let d = &mut outbound.dialer;
        for key in &overrides.dialer_keys {
            match key.as_str() {
                "bind_interface" => d.bind_interface = o.bind_interface.clone(),
                "inet4_bind_address" => d.inet4_bind_address = o.inet4_bind_address,
                "inet6_bind_address" => d.inet6_bind_address = o.inet6_bind_address,
                "bind_address_no_port" => d.bind_address_no_port = o.bind_address_no_port,
                "protect_path" => d.protect_path = o.protect_path.clone(),
                "routing_mark" => d.routing_mark = o.routing_mark,
                "reuse_addr" => d.reuse_addr = o.reuse_addr,
                "netns" => d.netns = o.netns.clone(),
                "connect_timeout" => d.connect_timeout = o.connect_timeout,
                "tcp_fast_open" => d.tcp_fast_open = o.tcp_fast_open,
                "tcp_multi_path" => d.tcp_multi_path = o.tcp_multi_path,
                "disable_tcp_keep_alive" => d.disable_tcp_keep_alive = o.disable_tcp_keep_alive,
                "tcp_keep_alive" => d.tcp_keep_alive = o.tcp_keep_alive,
                "tcp_keep_alive_interval" => d.tcp_keep_alive_interval = o.tcp_keep_alive_interval,
                "tcp_keep_alive_count" => d.tcp_keep_alive_count = o.tcp_keep_alive_count,
                "udp_gso" => d.udp_gso = o.udp_gso,
                "udp_fragment" => d.udp_fragment = o.udp_fragment,
                "network_strategy" => d.network_strategy = o.network_strategy.clone(),
                "network_type" => d.network_type = o.network_type.clone(),
                "fallback_network_type" => {
                    d.fallback_network_type = o.fallback_network_type.clone()
                }
                "fallback_delay" => d.fallback_delay = o.fallback_delay,
                _ => {}
            }
        }
    }
    if let Some(detour) = outbound_detour(&outbound.kind).map(str::to_string) {
        if node_tags.contains(&detour) {
            set_outbound_detour(&mut outbound.kind, Some(format!("{provider_tag}/{detour}")));
        } else if detour
            .strip_prefix(&format!("{provider_tag}/"))
            .is_none_or(|rest| !node_tags.iter().any(|t| t == rest))
        {
            set_outbound_detour(&mut outbound.kind, None);
        }
    }
    if outbound_detour(&outbound.kind).is_none() {
        if let Some(detour) = &overrides.dialer_detour {
            set_outbound_detour(&mut outbound.kind, Some(detour.clone()));
        }
    }
    if let Some(resolver) = &overrides.dialer_domain_resolver {
        match &mut outbound.kind {
            OutboundKind::Direct {
                domain_resolver, ..
            }
            | OutboundKind::Socks {
                domain_resolver, ..
            }
            | OutboundKind::Shadowsocks {
                domain_resolver, ..
            }
            | OutboundKind::Vless {
                domain_resolver, ..
            }
            | OutboundKind::Vmess {
                domain_resolver, ..
            }
            | OutboundKind::Trojan {
                domain_resolver, ..
            }
            | OutboundKind::AnyTls {
                domain_resolver, ..
            }
            | OutboundKind::ShadowTls {
                domain_resolver, ..
            }
            | OutboundKind::Hysteria2 {
                domain_resolver, ..
            }
            | OutboundKind::Tuic {
                domain_resolver, ..
            }
            | OutboundKind::Ssh {
                domain_resolver, ..
            }
            | OutboundKind::Http {
                domain_resolver, ..
            }
            | OutboundKind::Naive {
                domain_resolver, ..
            }
            | OutboundKind::Snell {
                domain_resolver, ..
            }
            | OutboundKind::Hysteria {
                domain_resolver, ..
            }
            | OutboundKind::Cns {
                domain_resolver, ..
            }
            | OutboundKind::Tor {
                domain_resolver, ..
            } => *domain_resolver = Some(resolver.clone()),
            _ => {}
        }
    }
    if overrides.dialer_domain_resolver.is_none() {
        if let Some(strategy) = &overrides.dialer_domain_strategy {
            // override_dialer.domain_strategy overrides each
            // node's resolution family (creating a strategy-only
            // resolver when the node has none).
            if let Some(slot) = outbound_domain_resolver_mut(&mut outbound.kind) {
                match slot {
                    Some(resolver) => resolver.strategy = Some(strategy.clone()),
                    None => {
                        *slot = Some(DomainResolver {
                            explicit_server: false,
                            server: None,
                            strategy: Some(strategy.clone()),
                            disable_cache: false,
                            rewrite_ttl: None,
                            timeout: None,
                            disable_optimistic_cache: false,
                            client_subnet: None,
                        });
                    }
                }
            }
        }
    }
    // provider/parser/parser.go overrideOutbounds applies
    // overrideTLSOption to http/tuic/vmess/vless/trojan/hysteria/
    // shadowtls/hysteria2/anytls/naive nodes.
    let tls_slot = match &mut outbound.kind {
        OutboundKind::Vless { tls, .. }
        | OutboundKind::Vmess { tls, .. }
        | OutboundKind::Trojan { tls, .. }
        | OutboundKind::AnyTls { tls, .. }
        | OutboundKind::ShadowTls { tls, .. }
        | OutboundKind::Hysteria2 { tls, .. }
        | OutboundKind::Tuic { tls, .. }
        | OutboundKind::Http { tls, .. }
        | OutboundKind::Naive { tls, .. }
        | OutboundKind::Hysteria { tls, .. } => Some(tls),
        _ => None,
    };
    if let Some(slot) = tls_slot {
        apply_tls_override(slot, overrides);
    }
    if let OutboundKind::AnyTls {
        client_metadata,
        disable_reuse,
        ..
    } = &mut outbound.kind
    {
        if let Some(v) = &overrides.anytls_client_metadata {
            *client_metadata = v.clone();
        }
        if let Some(v) = overrides.anytls_disable_reuse {
            *disable_reuse = v;
        }
    }
}

/// provider/parser/parser.go overrideTLSOption, field-wise
/// with pointer semantics and its cross-field clearing
/// (certificate vs certificate_path, pin vs public-key pins,
/// client cert/key vs their paths, ech config vs config_path).
/// A node without a TLS block gains one only when
/// override_tls.enabled is true; enabled=false clears the
/// block; ech/utls/reality enabled=false clears the sub-block.
fn apply_tls_override(slot: &mut Option<TlsOptions>, overrides: &ProviderOverrides) {
    if slot.is_none() {
        if overrides.tls_enabled != Some(true) {
            return;
        }
        *slot = Some(TlsOptions {
            enabled: true,
            ..Default::default()
        });
    }
    if overrides.tls_enabled == Some(false) {
        *slot = Some(TlsOptions::default());
        return;
    }
    let tls = slot.as_mut().expect("tls block present");
    if overrides.tls_enabled == Some(true) {
        tls.enabled = true;
    }
    if let Some(v) = overrides.tls_disable_sni {
        tls.disable_sni = v;
    }
    if let Some(v) = &overrides.tls_server_name {
        tls.server_name = Some(v.clone());
    }
    if let Some(v) = &overrides.tls_certificate_server_name {
        tls.certificate_server_name = v.clone();
    }
    if let Some(v) = overrides.tls_insecure {
        tls.insecure = v;
    }
    if let Some(v) = &overrides.tls_alpn {
        tls.alpn = v.clone();
    }
    if let Some(v) = &overrides.tls_min_version {
        tls.min_version = v.clone();
    }
    if let Some(v) = &overrides.tls_max_version {
        tls.max_version = v.clone();
    }
    if let Some(v) = &overrides.tls_cipher_suites {
        tls.cipher_suites = v.clone();
    }
    if let Some(v) = &overrides.tls_curve_preferences {
        tls.curve_preferences = v.clone();
    }
    if let Some(v) = &overrides.tls_certificate {
        tls.certificate = v.clone();
        if overrides.tls_certificate_path.is_none() {
            tls.certificate_path = String::new();
        }
    }
    if let Some(v) = &overrides.tls_certificate_path {
        tls.certificate_path = v.clone();
        if overrides.tls_certificate.is_none() {
            tls.certificate = Vec::new();
        }
    }
    if let Some(v) = &overrides.tls_certificate_public_key_sha256 {
        tls.certificate_public_key_sha256 = v.clone();
        tls.certificate_sha256 = Vec::new();
        if overrides.tls_certificate_pin_sha256.is_none() {
            tls.certificate_pin_sha256 = String::new();
        }
    }
    if let Some(v) = &overrides.tls_client_certificate {
        tls.client_certificate = v.clone();
        if overrides.tls_client_certificate_path.is_none() {
            tls.client_certificate_path = String::new();
        }
    }
    if let Some(v) = &overrides.tls_client_certificate_path {
        tls.client_certificate_path = v.clone();
        if overrides.tls_client_certificate.is_none() {
            tls.client_certificate = Vec::new();
        }
    }
    if let Some(v) = &overrides.tls_client_key {
        tls.client_key = v.clone();
        if overrides.tls_client_key_path.is_none() {
            tls.client_key_path = String::new();
        }
    }
    if let Some(v) = &overrides.tls_client_key_path {
        tls.client_key_path = v.clone();
        if overrides.tls_client_key.is_none() {
            tls.client_key = Vec::new();
        }
    }
    if let Some(v) = &overrides.tls_certificate_pin_sha256 {
        tls.certificate_pin_sha256 = v.clone();
        if overrides.tls_certificate_public_key_sha256.is_none() {
            tls.certificate_public_key_sha256 = Vec::new();
            tls.certificate_sha256 = Vec::new();
        }
    }
    if let Some(v) = overrides.tls_fragment {
        // Present pointer replaces the method wholesale:
        // Disabled clears all node flags, each method sets
        // exactly one.
        tls.fragment = v == TlsFragmentOverride::Segment;
        tls.record_fragment = v == TlsFragmentOverride::Record;
        tls.disorder_fragment = v == TlsFragmentOverride::Disorder;
    }
    if let Some(v) = &overrides.tls_fragment_fallback_delay {
        tls.fragment_fallback_delay = v.clone();
    }
    if let Some(v) = overrides.tls_kernel_tx {
        tls.kernel_tx = v;
    }
    if let Some(v) = overrides.tls_kernel_rx {
        tls.kernel_rx = v;
    }
    if let Some(e) = &overrides.tls_ech {
        if e.enabled == Some(false) {
            tls.ech = Some(EchOptions::default());
        } else {
            let ech = tls.ech.get_or_insert_with(EchOptions::default);
            if let Some(v) = e.enabled {
                ech.enabled = v;
            }
            if let Some(v) = &e.config {
                ech.config = v.clone();
                if e.config_path.is_none() {
                    ech.config_path = String::new();
                }
            }
            if let Some(v) = &e.config_path {
                ech.config_path = v.clone();
                if e.config.is_none() {
                    ech.config = Vec::new();
                }
            }
            if let Some(v) = e.pq_signature_schemes_enabled {
                ech.pq_signature_schemes_enabled = v;
            }
            if let Some(v) = e.dynamic_record_sizing_disabled {
                ech.dynamic_record_sizing_disabled = v;
            }
        }
    }
    if let Some(u) = &overrides.tls_utls {
        if u.enabled == Some(false) {
            tls.utls = Some(UtlsOptions::default());
        } else {
            let utls = tls.utls.get_or_insert_with(UtlsOptions::default);
            if let Some(v) = u.enabled {
                utls.enabled = v;
            }
            if let Some(v) = &u.fingerprint {
                utls.fingerprint = v.clone();
            }
        }
    }
    if let Some(r) = &overrides.tls_reality {
        if r.enabled == Some(false) {
            tls.reality = Some(RealityOptions::default());
        } else {
            let reality = tls.reality.get_or_insert_with(RealityOptions::default);
            if let Some(v) = r.enabled {
                reality.enabled = v;
            }
            if let Some(v) = &r.public_key {
                reality.public_key = v.clone();
            }
            if let Some(v) = &r.short_id {
                reality.short_id = v.clone();
            }
        }
    }
}

/// Inline providers only prefix internal detours and keep external ones
/// (adapter/provider/adapter.go RewriteDetourForProvider).
pub fn rewrite_inline_detour(outbound: &mut Outbound, provider_tag: &str, node_tags: &[String]) {
    if let Some(detour) = outbound_detour(&outbound.kind).map(str::to_string) {
        if node_tags.contains(&detour) {
            set_outbound_detour(&mut outbound.kind, Some(format!("{provider_tag}/{detour}")));
        }
    }
}

/// RewriteDetourForProviderEndpoints: same prefixing for inline
/// provider endpoints.
pub fn rewrite_inline_endpoint_detour(
    endpoint: &mut Endpoint,
    provider_tag: &str,
    node_tags: &[String],
) {
    if let Some(detour) = endpoint.detour().map(str::to_string) {
        if node_tags.contains(&detour) {
            if let Some(slot) = endpoint.detour_mut() {
                *slot = Some(format!("{provider_tag}/{detour}"));
            }
        }
    }
}

/// provider/parser/parser.go overrideEndpoints: dialer overrides
/// like outbounds, except masque/openvpn/openconnect/ikev2 client
/// endpoints preserve an external (non-provider) detour;
/// override_endpoint.on_demand replaces the client on_demand.
pub fn apply_endpoint_overrides(
    endpoint: &mut Endpoint,
    provider_tag: &str,
    node_tags: &[String],
    overrides: &ProviderOverrides,
) {
    let preserve_external = matches!(
        endpoint.kind,
        EndpointKind::MasqueClient(_)
            | EndpointKind::OpenVpnClient(_)
            | EndpointKind::OpenConnect(_)
            | EndpointKind::IkeV2Client(_)
            | EndpointKind::SstpClient(_)
    );
    // override_dialer socket fields (pointer semantics).
    {
        let o = &overrides.dialer_options;
        let d = &mut endpoint.dialer;
        for key in &overrides.dialer_keys {
            match key.as_str() {
                "bind_interface" => d.bind_interface = o.bind_interface.clone(),
                "inet4_bind_address" => d.inet4_bind_address = o.inet4_bind_address,
                "inet6_bind_address" => d.inet6_bind_address = o.inet6_bind_address,
                "bind_address_no_port" => d.bind_address_no_port = o.bind_address_no_port,
                "protect_path" => d.protect_path = o.protect_path.clone(),
                "routing_mark" => d.routing_mark = o.routing_mark,
                "reuse_addr" => d.reuse_addr = o.reuse_addr,
                "netns" => d.netns = o.netns.clone(),
                "connect_timeout" => d.connect_timeout = o.connect_timeout,
                "tcp_fast_open" => d.tcp_fast_open = o.tcp_fast_open,
                "tcp_multi_path" => d.tcp_multi_path = o.tcp_multi_path,
                "disable_tcp_keep_alive" => d.disable_tcp_keep_alive = o.disable_tcp_keep_alive,
                "tcp_keep_alive" => d.tcp_keep_alive = o.tcp_keep_alive,
                "tcp_keep_alive_interval" => d.tcp_keep_alive_interval = o.tcp_keep_alive_interval,
                "tcp_keep_alive_count" => d.tcp_keep_alive_count = o.tcp_keep_alive_count,
                "udp_gso" => d.udp_gso = o.udp_gso,
                "udp_fragment" => d.udp_fragment = o.udp_fragment,
                "network_strategy" => d.network_strategy = o.network_strategy.clone(),
                "network_type" => d.network_type = o.network_type.clone(),
                "fallback_network_type" => {
                    d.fallback_network_type = o.fallback_network_type.clone()
                }
                "fallback_delay" => d.fallback_delay = o.fallback_delay,
                _ => {}
            }
        }
    }
    if let Some(detour) = endpoint.detour().map(str::to_string) {
        if node_tags.contains(&detour) {
            if let Some(slot) = endpoint.detour_mut() {
                *slot = Some(format!("{provider_tag}/{detour}"));
            }
        } else if !preserve_external
            && detour
                .strip_prefix(&format!("{provider_tag}/"))
                .is_none_or(|rest| !node_tags.iter().any(|t| t == rest))
        {
            if let Some(slot) = endpoint.detour_mut() {
                *slot = None;
            }
        }
    }
    if endpoint.detour().is_none() {
        if let Some(detour) = &overrides.dialer_detour {
            if let Some(slot) = endpoint.detour_mut() {
                *slot = Some(detour.clone());
            }
        }
    }
    if let Some(resolver) = &overrides.dialer_domain_resolver {
        if let Some(slot) = endpoint.domain_resolver_mut() {
            *slot = Some(resolver.clone());
        }
    }
    if let Some(on_demand) = overrides.endpoint_on_demand {
        if let Some(slot) = endpoint.on_demand_mut() {
            *slot = on_demand;
        }
    }
}

/// option/provider.go override_* subset.
/// Subscription content parsing, provider/parser/parser.go
/// ParseSubscription order: sing-box JSON, Clash, SIP008, raw links.
/// The first parser yielding at least one node wins; parser errors
/// accumulate into the final "no servers found" error. Returned
/// nodes keep raw (possibly empty) tags; naming/filtering/
/// overrides happen in core. WireGuard/MASQUE Clash proxies and
/// sing-box `endpoints` entries come back as provider endpoints
/// (clash.go ParseClashSubscription / sing_box.go).
///
/// Deviation (explicit): SBR silently skips unknown Clash proxy
/// types; here those (and Tailscale proxies, which have no
/// Clash-provider mapping) are skipped with a counted note instead of
/// silently. Nodes of a known type that this kernel cannot
/// build come back in `failed` (per-node update semantics,
/// adapter/provider/update.go UpdateNodes: the old node with
/// the same tag is retained, other nodes still update, and the
/// aggregated error is returned); when nothing usable remains
/// the error lists every skip/failure. In reF1nd the same
/// split happens one stage later (options parse whole-document,
/// construction fails per node in UpdateNodes); this kernel
/// validates at parse, so the per-node split is here.
pub struct SubscriptionNodes {
    pub outbounds: Vec<Outbound>,
    pub endpoints: Vec<Endpoint>,
    pub notes: Vec<String>,
    pub failed: Vec<FailedSubscriptionNode>,
}

/// One subscription node that failed to build, with its raw
/// (pre-prefix) tag so core can retain the previous node.
pub struct FailedSubscriptionNode {
    pub tag: String,
    pub error: String,
}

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

/// D-06: official legacy check compares the whole
/// InboundOptions struct to zero (option/inbound.go), so
/// sniff_timeout zero ("0"/"0s"/0) is accepted while any
/// non-zero value, negative included, is rejected.

#[derive(Debug, Clone)]
pub enum InboundKind {
    Mixed {
        listen: ListenOptions,
        users: Vec<User>,
        /// option/simple.go HTTPMixedInboundOptions.SetSystemProxy.
        set_system_proxy: bool,
        tls: Option<InboundTlsConfig>,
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
        tls: Option<InboundTlsConfig>,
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
        tls: Option<InboundTlsConfig>,
        transport: Option<Transport>,
        multiplex: crate::InboundMultiplexOptions,
    },
    Vmess {
        listen: ListenOptions,
        authenticated_length_mode: VmessLengthMode,
        users: Vec<NamedUser>,
        tls: Option<InboundTlsConfig>,
        transport: Option<Transport>,
        multiplex: crate::InboundMultiplexOptions,
    },
    Trojan {
        listen: ListenOptions,
        users: Vec<NamedUser>,
        tls: Option<InboundTlsConfig>,
        transport: Option<Transport>,
        fallback: Option<(String, u16)>,
        fallback_for_alpn: Vec<(String, String, u16)>,
        multiplex: crate::InboundMultiplexOptions,
    },
    AnyTls {
        listen: ListenOptions,
        users: Vec<NamedUser>,
        tls: Option<InboundTlsConfig>,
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
        tls: Option<InboundTlsConfig>,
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
        tls: Option<InboundTlsConfig>,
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
        tls: Option<InboundTlsConfig>,
        quic: QuicOptions,
    },
    Naive {
        listen: ListenOptions,
        users: Vec<User>,
        network: Vec<String>,
        quic_congestion_control: String,
        tls: Option<InboundTlsConfig>,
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
    /// option/tailcat.go TailcatInboundOptions
    /// (protocol/tailscale/tailcat_inbound.go).
    Tailcat(Box<TailcatInboundOptions>),
    /// Modeled/validated types whose runtime is platform- or
    /// endpoint-bound and not ported; startup errors explicitly
    /// listing every such inbound (redirect/tproxy need original
    /// destination syscalls,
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
            InboundKind::Tailcat(_) => "tailcat",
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
            | InboundKind::Tailcat(_)
            | InboundKind::Unimplemented { .. } => None,
        }
    }
    /// Inbound TLS options where the protocol has them
    /// (option/tls.go InboundTLSOptionsContainer).
    pub fn tls_mut(&mut self) -> Option<&mut InboundTlsConfig> {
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
            | InboundKind::Naive { tls, .. } => tls.as_mut(),
            _ => None,
        }
    }
    pub fn tls(&self) -> Option<&InboundTlsConfig> {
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

// One `option/outbound.go` DialerOptions object as embedded by
// option/cloudflared.go (`control_dialer` / `tunnel_dialer`):
// `detour` names an outbound, the rest are socket options.
// `domain_resolver` / `domain_strategy` inside these objects
// are rejected at parse time (explicit error, not modeled).

/// ParseLevel (empty = info upstream, `log/log.go` New).
#[derive(Debug, Clone, Default)]
pub struct LogOptions {
    pub disabled: bool,
    pub level: Option<String>,
    pub output: Option<String>,
    pub timestamp: bool,
}

pub const LOG_LEVELS: &[&str] = &[
    "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic",
];

#[derive(Debug, Clone, Default)]
pub struct NtpOptions {
    pub enabled: bool,
    pub interval: Option<String>,
    pub write_to_system: bool,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub detour: Option<String>,
    pub domain_resolver: Option<String>,
    /// Legacy dialer domain_strategy / domain_resolver.strategy.
    pub domain_strategy: Option<String>,
    pub dialer: DialerOptions,
}

impl NtpOptions {
    /// sing `common/ntp` NewService: an empty/invalid server
    /// defaults to `time.apple.com` (never a startup error).
    pub fn server_or_default(&self) -> &str {
        self.server
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("time.apple.com")
    }

    /// sing `common/ntp` NewService: port 0 defaults to 123.
    pub fn server_port_or_default(&self) -> u16 {
        match self.server_port {
            Some(port) if port != 0 => port,
            _ => 123,
        }
    }

    /// sing `common/ntp` NewService: interval <= 0 (unset, "0",
    /// or negative) defaults to 30 minutes; a positive interval
    /// is used as-is.
    pub fn interval_or_default(&self) -> std::time::Duration {
        self.interval
            .as_deref()
            .and_then(parse_duration)
            .filter(|d| !d.is_zero())
            .unwrap_or(std::time::Duration::from_secs(30 * 60))
    }
}

#[derive(Debug, Clone, Default)]
pub struct DerpMeshWith {
    pub server: String,
    pub server_port: u16,
    pub host: String,
    pub tls: Option<TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: DialerOptions,
}

#[derive(Debug, Clone)]
pub struct DerpVerifyClientUrl {
    pub url: String,
    pub http_client: Option<HttpClientRef>,
}

#[derive(Debug, Clone, Default)]
pub struct Service {
    pub service_type: String,
    pub tag: String,
    pub listen: Option<ListenOptions>,
    pub tls: Option<InboundTlsConfig>,
    /// api secret / derp home etc. per type below.
    pub secret: Option<String>,
    pub access_control_allow_origin: Vec<String>,
    pub access_control_allow_private_network: bool,
    /// api dashboard (enabled, path); download_url/http_client/
    /// update_interval are recorded as unimplemented flags.
    pub dashboard_enabled: bool,
    pub dashboard_path: Option<String>,
    pub dashboard_download_url: Option<String>,
    pub dashboard_http_client: Option<HttpClientRef>,
    pub dashboard_update_interval: Option<String>,
    /// ssm-api: (route prefix, inbound tag) in config order
    /// (`option/ssmapi.go` Servers TypedMap).
    pub ssm_servers: Vec<(String, String)>,
    pub cache_path: Option<String>,
    /// derp (`option/tailscale.go` DERPServiceOptions).
    pub config_path: Option<String>,
    pub verify_client_endpoint: Vec<String>,
    pub verify_client_url: Vec<DerpVerifyClientUrl>,
    pub verify_client_inbound: Vec<String>,
    pub verify_client_key: Vec<String>,
    pub home: Option<String>,
    pub mesh_with: Vec<DerpMeshWith>,
    pub mesh_psk: Option<String>,
    pub mesh_psk_file: Option<String>,
    pub stun_listen: Option<ListenOptions>,
    pub stun_enabled: bool,
    /// hysteria-realm users (name, token, max_realms).
    pub realm_users: Vec<(String, String, i64)>,
    /// oom-killer (`option/oom_killer.go`).
    pub memory_limit: Option<u64>,
    pub safety_margin: Option<u64>,
    pub min_interval: Option<String>,
    pub max_interval: Option<String>,
    /// usbip (`option/usbip.go`).
    pub usbip_provider: String,
    pub usbip_devices: Vec<UsbipDeviceMatch>,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub detour: Option<String>,
    /// usbip-client dialer domain_resolver/domain_strategy.
    pub domain_resolver: Option<DomainResolver>,
    /// usbip-client full DialerOptions (`option/usbip.go`
    /// USBIPClientServiceOptions embeds DialerOptions); applied
    /// to the server dial like `service/usbip/client.go`.
    pub dialer: DialerOptions,
    /// ccm/ocm (SBR `option/ccm.go`, `option/ocm.go`).
    pub credential_path: Option<String>,
    pub users: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub usages_path: Option<String>,
}

/// `option/usbip.go` USBIPDeviceMatch.
#[derive(Debug, Clone, Default)]
pub struct UsbipDeviceMatch {
    pub bus_id: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial: String,
}

#[derive(Debug, Clone, Default)]
pub struct CacheFileOptions {
    pub enabled: bool,
    pub path: Option<String>,
    pub cache_id: Option<String>,
    pub store_fakeip: bool,
    pub store_dns: bool,
    pub buffer_size: Option<u64>,
    pub flush_interval: Option<String>,
    /// Deprecated upstream, replaced by store_dns.
    pub store_rdrc: bool,
    pub rdrc_timeout: Option<String>,
}

/// `option/experimental.go` ClashAPIOptions (+ SBR external-ui
/// http client / update interval).
#[derive(Debug, Clone, Default)]
pub struct ClashApiOptions {
    pub external_controller: Option<String>,
    pub external_ui: Option<String>,
    pub external_ui_download_url: Option<String>,
    pub external_ui_download_detour: Option<String>,
    pub external_ui_http_client: Option<HttpClientRef>,
    pub external_ui_update_interval: Option<String>,
    /// Kernel extension (not upstream/reF1nd): bound for one
    /// external_ui download. Absent or "0" = no cap (upstream
    /// synchronous download); set it to keep a stalled
    /// dashboard download from holding startup (prism.13).
    pub external_ui_download_timeout: Option<String>,
    pub secret: Option<String>,
    pub default_mode: Option<String>,
    pub access_control_allow_origin: Vec<String>,
    pub access_control_allow_private_network: bool,
    /// Deprecated pre-1.8 fields; upstream rejects them at server
    /// construction (`experimental/clashapi/server.go` NewServer).
    pub deprecated_cache_fields: bool,
}

impl ClashApiOptions {
    /// Parsed `external_ui_download_timeout`; None = unbounded.
    pub fn external_ui_download_timeout(&self) -> Option<std::time::Duration> {
        self.external_ui_download_timeout
            .as_deref()
            .and_then(parse_duration)
            .filter(|d| !d.is_zero())
    }
}

/// `option/experimental.go` V2RayAPIOptions.
#[derive(Debug, Clone, Default)]
pub struct V2RayApiOptions {
    pub listen: Option<String>,
    pub stats_enabled: bool,
    pub stats_inbounds: Vec<String>,
    pub stats_outbounds: Vec<String>,
    pub stats_users: Vec<String>,
}

/// SBR `option/experimental.go` ObservabilityOptions.
#[derive(Debug, Clone, Default)]
pub struct ObservabilityOptions {
    pub enabled: bool,
    pub recent_connections: i64,
    pub recent_ttl: Option<String>,
    pub top_k_size: i64,
    pub expose_sensitive: bool,
}

/// `option/debug.go` DebugOptions. The Go runtime knobs
/// (gc_percent/max_stack/max_threads/panic_on_fault/trace_back/
/// memory_limit) have no Rust runtime equivalent: they are
/// modeled and accepted, applied as far as this kernel can
/// (see engine services debug handling), never silently
/// dropped at parse time. `oom_killer` presence is rejected
/// at startup with the upstream text (debug.go
/// checkDebugOptions).
#[derive(Debug, Clone, Default)]
pub struct DebugOptions {
    pub listen: Option<String>,
    pub gc_percent: Option<i64>,
    pub max_stack: Option<i64>,
    pub max_threads: Option<i64>,
    pub panic_on_fault: Option<bool>,
    pub trace_back: Option<String>,
    pub memory_limit: Option<u64>,
    pub oom_killer: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct ExperimentalOptions {
    pub cache_file: Option<CacheFileOptions>,
    pub clash_api: Option<ClashApiOptions>,
    pub v2ray_api: Option<V2RayApiOptions>,
    pub debug: Option<DebugOptions>,
    pub observability: Option<ObservabilityOptions>,
    pub urltest_unified_delay: bool,
    /// Optional strict XFF policy (extension; official has no
    /// such field and trusts XFF unconditionally).
    pub x_forwarded_for: crate::XForwardedForOptions,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub log: LogOptions,
    pub ntp: NtpOptions,
    pub certificate: CertificateOptions,
    pub certificate_providers: Vec<CertificateProvider>,
    pub http_clients: Vec<HttpClient>,
    pub network_namespaces: Vec<NetworkNamespace>,
    pub services: Vec<Service>,
    pub experimental: ExperimentalOptions,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub endpoints: Vec<Endpoint>,
    pub providers: Vec<Provider>,
    pub route: Route,
    pub dns: DnsOptions,
}

impl Options {
    /// Every inbound-TLS options block in the config
    /// (inbounds, services, masque-server endpoints): the
    /// engine scans these at startup to create inline
    /// certificate providers / legacy ACME, mirroring
    /// manager.Resolve at each std_server construction.
    pub fn all_inbound_tls(&self) -> Vec<&InboundTlsConfig> {
        let mut out: Vec<&InboundTlsConfig> = Vec::new();
        for inbound in &self.inbounds {
            if let Some(tls) = inbound.kind.tls() {
                out.push(tls);
            }
        }
        for service in &self.services {
            if let Some(tls) = &service.tls {
                out.push(tls);
            }
        }
        for endpoint in &self.endpoints {
            if let EndpointKind::MasqueServer(server) = &endpoint.kind {
                if let Some(tls) = &server.tls {
                    out.push(tls);
                }
            }
            if let EndpointKind::SstpServer(server) = &endpoint.kind {
                if let Some(tls) = &server.tls {
                    out.push(tls);
                }
            }
        }
        out
    }

    /// Mutable variant: the engine injects cert-provider
    /// registry keys into the common TLS fields at construct
    /// time (Phase 2b).
    pub fn all_inbound_tls_mut(&mut self) -> Vec<&mut InboundTlsConfig> {
        let mut out: Vec<&mut InboundTlsConfig> = Vec::new();
        for inbound in &mut self.inbounds {
            if let Some(tls) = inbound.kind.tls_mut() {
                out.push(tls);
            }
        }
        for service in &mut self.services {
            if let Some(tls) = &mut service.tls {
                out.push(tls);
            }
        }
        for endpoint in &mut self.endpoints {
            match &mut endpoint.kind {
                EndpointKind::MasqueServer(server) => {
                    if let Some(tls) = &mut server.tls {
                        out.push(tls);
                    }
                }
                EndpointKind::SstpServer(server) => {
                    if let Some(tls) = &mut server.tls {
                        out.push(tls);
                    }
                }
                _ => {}
            }
        }
        out
    }
}
