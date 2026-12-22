//! TLS/QUIC value types (Phase 1b: moved from option;
//! option re-exports unchanged).

/// OutboundTLSOptions (option/tls.go), all fields modeled.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    pub enabled: bool,
    pub engine: String,
    pub disable_sni: bool,
    pub server_name: Option<String>,
    /// option/tls.go CertificateServerName: verification name
    /// override, SNI still uses server_name (common/tls
    /// std_client.go verificationServerName).
    pub certificate_server_name: String,
    /// option/tls.go CertificatePinSHA256: hex fingerprint
    /// (colons allowed), leaf or pinned-issuer verification
    /// (common/tls/certificate_pin.go).
    pub certificate_pin_sha256: String,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub min_version: String,
    pub max_version: String,
    pub cipher_suites: Vec<String>,
    pub curve_preferences: Vec<String>,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    /// Base64 (badoption.Listable[[]byte]) pins, decoded at dial time.
    pub certificate_sha256: Vec<String>,
    pub certificate_public_key_sha256: Vec<String>,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: String,
    pub client_key: Vec<String>,
    pub client_key_path: String,
    /// option/tls.go TLSFragment method, split into mutually
    /// exclusive flags: fragment = "segment" (or legacy
    /// true), record_fragment = "record" (or legacy
    /// record_fragment), disorder_fragment = "disorder".
    pub fragment: bool,
    pub fragment_fallback_delay: String,
    pub record_fragment: bool,
    pub disorder_fragment: bool,
    pub spoof: String,
    pub spoof_method: String,
    pub kernel_tx: bool,
    pub kernel_rx: bool,
    pub handshake_timeout: String,
    pub ech: Option<EchOptions>,
    pub utls: Option<UtlsOptions>,
    pub reality: Option<RealityOptions>,
}

/// OutboundECHOptions (option/tls.go).
#[derive(Debug, Clone, Default)]
pub struct EchOptions {
    pub enabled: bool,
    pub config: Vec<String>,
    pub config_path: String,
    pub query_server_name: String,
    /// Deprecated legacy fields (option/tls.go
    /// OutboundECHOptions): official errors when either is set
    /// on an enabled ECH client (common/tls/ech.go).
    pub pq_signature_schemes_enabled: bool,
    pub dynamic_record_sizing_disabled: bool,
}

/// OutboundUTLSOptions (option/tls.go); fingerprint enum there.
#[derive(Debug, Clone, Default)]
pub struct UtlsOptions {
    pub enabled: bool,
    pub fingerprint: String,
}

/// OutboundRealityOptions (option/tls.go).
#[derive(Debug, Clone, Default)]
pub struct RealityOptions {
    pub enabled: bool,
    pub public_key: String,
    pub short_id: String,
}

/// QUICOptions (option/http.go, embedding HTTP2Options): flattened into
/// hysteria2/tuic outbounds. Windows are byte counts
/// (byteformats.MemoryBytes: number or "8MB"-style string).
#[derive(Debug, Clone, Default)]
pub struct QuicOptions {
    pub idle_timeout: Option<String>,
    pub keep_alive_period: Option<String>,
    pub stream_receive_window: Option<u64>,
    pub connection_receive_window: Option<u64>,
    pub max_concurrent_streams: i64,
    pub initial_packet_size: i64,
    pub disable_path_mtu_discovery: bool,
}

#[derive(Debug, Clone)]
pub struct DomainResolver {
    /// DNS server tag; `None` when only a strategy was given
    /// (legacy dialer `domain_strategy`, option/outbound.go:
    /// deprecated, migrated to domain resolver) — resolution then
    /// uses `route.default_domain_resolver`'s server, else the
    /// DNS final/rules.
    pub server: Option<String>,
    pub strategy: Option<String>,
    pub disable_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub timeout: Option<String>,
    pub disable_optimistic_cache: bool,
    pub client_subnet: Option<String>,
}

impl DomainResolver {
    pub fn server_tag(&self) -> Option<&str> {
        self.server.as_deref().filter(|s| !s.is_empty())
    }
}
