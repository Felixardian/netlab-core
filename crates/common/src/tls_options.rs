//! TLS/QUIC value types (Phase 1b: moved from option;
//! option re-exports unchanged).

/// Official default TLS handshake timeout: C.TCPTimeout
/// (constant/timeout.go). Every official constructor applies
/// it the same way -- `if options.HandshakeTimeout > 0` use
/// the configured value, else TCPTimeout (common/tls/
/// std_client.go, utls_client.go, system_client_engine.go,
/// std_server.go, reality_server.go; common/tls/server.go
/// ServerHandshake re-applies it when the config carries 0).
/// Unset and explicit zero therefore both mean 15s: never an
/// immediate timeout, never an unbounded wait.
pub const TLS_HANDSHAKE_TIMEOUT_DEFAULT: std::time::Duration = std::time::Duration::from_secs(15);

/// Resolve a raw `handshake_timeout` config value. `None`
/// (unset), empty, and explicit zero resolve to
/// [`TLS_HANDSHAKE_TIMEOUT_DEFAULT`]; a positive value is
/// honored verbatim; `None` is returned only for a malformed
/// non-empty value so callers can report it.
pub fn resolve_tls_handshake_timeout(raw: Option<&str>) -> Option<std::time::Duration> {
    match raw {
        None | Some("") => Some(TLS_HANDSHAKE_TIMEOUT_DEFAULT),
        Some(value) => crate::parse_duration(value).map(normalize_tls_handshake_timeout_value),
    }
}

/// Normalize an already-parsed handshake timeout: `None` and
/// zero become [`TLS_HANDSHAKE_TIMEOUT_DEFAULT`].
pub fn normalize_tls_handshake_timeout(
    timeout: Option<std::time::Duration>,
) -> std::time::Duration {
    timeout.map_or(
        TLS_HANDSHAKE_TIMEOUT_DEFAULT,
        normalize_tls_handshake_timeout_value,
    )
}

fn normalize_tls_handshake_timeout_value(timeout: std::time::Duration) -> std::time::Duration {
    if timeout.is_zero() {
        TLS_HANDSHAKE_TIMEOUT_DEFAULT
    } else {
        timeout
    }
}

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

/// Identity only, never TLS material. A fresh configuration owns a new
/// scope and its clones share it (common/tls/ech.go ECHClientConfig.Clone).
/// Keep the allocation alive while cached. Debug prints no address, so
/// identity does not affect configuration fingerprints.
#[derive(Clone, Debug, Default)]
pub struct EchQueryScope(std::sync::Arc<()>);

impl PartialEq for EchQueryScope {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for EchQueryScope {}

impl std::hash::Hash for EchQueryScope {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::ptr::hash(std::sync::Arc::as_ptr(&self.0), state);
    }
}

/// OutboundECHOptions (option/tls.go).
#[derive(Debug, Clone, Default)]
pub struct EchOptions {
    pub enabled: bool,
    pub config: Vec<String>,
    pub config_path: String,
    pub query_server_name: String,
    /// Runtime identity, never read from JSON.
    pub query_scope: EchQueryScope,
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

/// Default HTTP/2 receive windows when HTTP2Options leaves them
/// unset. Official sing-box builds on Go x/net/http2 Transport,
/// whose defaults are stream 4 MiB (`transportDefaultStreamFlow`)
/// and connection 1 GiB (`transportDefaultConnFlow`). We match
/// the stream default exactly; the connection default is capped
/// at 16 MiB as a memory guard (the h2 crate queues in-flight
/// DATA until the reader releases capacity, so a 1 GiB window is
/// a 1 GiB buffering promise per pooled session). 16 MiB still
/// sustains ~1.3 Gbps at 100 ms RTT, far above the chained-proxy
/// case this fixes. Explicit config values always win; 0 means
/// unset (H18: an explicit 0 window deadlocks flow control).
pub const DEFAULT_H2_STREAM_RECEIVE_WINDOW: u32 = 4 << 20;
pub const DEFAULT_H2_CONNECTION_RECEIVE_WINDOW: u32 = 16 << 20;

/// Inbound HTTP/2 concurrent-stream cap. The h2 crate
/// defaults to unlimited, so one inbound connection could
/// spawn unbounded handler tasks/bridges; Go's
/// x/net/http2 server defaults to 250 concurrent streams
/// (`http2.Server.MaxConcurrentStreams` zero value), which
/// this matches. Explicit protocol configuration (QUIC
/// options on the masque h2 path) still wins where it
/// exists.
pub const H2_SERVER_MAX_CONCURRENT_STREAMS: u32 = 250;

/// Inbound HTTP/2 idle close: a connection with no active
/// streams and no new stream for this long is closed by
/// the accept loop (explicit resource-policy deviation;
/// official http2/grpc servers keep idle connections
/// unless keepalive options say otherwise). Five minutes
/// bounds idle sockets/tasks without churning pooled
/// transport connections between bursts; a configured
/// keepalive that pings without streams disables it.
pub const H2_SERVER_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Resolve (stream, connection) h2 receive windows from optional
/// config values, applying the defaults above and clamping to
/// 2^31-1, the largest legal HTTP/2 flow-control window.
pub fn h2_receive_windows(stream: Option<u64>, connection: Option<u64>) -> (u32, u32) {
    let resolve = |value: Option<u64>, default: u32| match value.filter(|w| *w > 0) {
        Some(window) => window.min(i32::MAX as u64) as u32,
        None => default,
    };
    (
        resolve(stream, DEFAULT_H2_STREAM_RECEIVE_WINDOW),
        resolve(connection, DEFAULT_H2_CONNECTION_RECEIVE_WINDOW),
    )
}

#[derive(Debug, Clone)]
pub struct DomainResolver {
    /// Set only for a nonempty configured tag. Legacy domain_strategy and
    /// empty strings can acquire a server from route.default_domain_resolver
    /// later, but must not opt a detour into local server resolution.
    pub explicit_server: bool,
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
    /// common/dialer/dialer.go: a strategy or inherited DNS default alone
    /// does not opt a domain detour into server-side address lookup here.
    pub fn explicit_for_detour(&self) -> bool {
        self.explicit_server && self.server_tag().is_some()
    }

    pub fn server_tag(&self) -> Option<&str> {
        self.server.as_deref().filter(|s| !s.is_empty())
    }
}

/// InboundTLSOptions stable fields (option/tls.go), Phase 2b:
/// certificate_provider/acme definitions stay in option; the
/// engine resolves them to registry keys and injects the keys
/// here, so tls never sees option types. Both keys set keeps
/// the official both-configured error distinguishable.
#[derive(Debug, Clone, Default)]
pub struct InboundTlsOptions {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub min_version: String,
    pub max_version: String,
    pub certificate: Vec<String>,
    pub certificate_path: String,
    pub key: Vec<String>,
    pub key_path: String,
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
    pub kernel_tx: bool,
    pub kernel_rx: bool,
    /// Engine-injected cert-provider registry key for
    /// tls.certificate_provider (tag or inline identity).
    pub certificate_provider_key: Option<String>,
    /// Engine-injected registry key for legacy tls.acme.
    pub acme_provider_key: Option<String>,
}

impl InboundTlsOptions {
    /// Fields that cannot be combined with an enabled
    /// REALITY inbound (C-TLS-2). Official
    /// common/tls/reality_server.go NewRealityServer rejects
    /// certificate_provider, acme with a domain,
    /// curve_preferences, certificate, client authentication
    /// (mode != NoClientCert or any client certificate/pin),
    /// key, and enabled ECH ("Reality is conflict with ECH")
    /// at construction. kTLS is the stated deviation:
    /// official wraps the REALITY config in
    /// KTlSServerConfig; kTLS-over-REALITY is not implemented
    /// here, so kernel_tx/kernel_rx error explicitly instead
    /// of fake-enabling. Provider/acme presence is checked by
    /// the caller (option holds the definitions, engine
    /// injects the registry keys checked here). Returns every
    /// conflict at once; empty when REALITY is not enabled.
    pub fn reality_conflicts(&self) -> Vec<&'static str> {
        if !self.enabled || !self.reality.as_ref().is_some_and(|r| r.enabled) {
            return Vec::new();
        }
        let mut conflicts = Vec::new();
        if self.certificate_provider_key.is_some() {
            conflicts.push("certificate_provider is unavailable in reality");
        }
        if self.acme_provider_key.is_some() {
            conflicts.push("acme is unavailable in reality");
        }
        if !self.curve_preferences.is_empty() {
            conflicts.push("curve preferences is unavailable in reality");
        }
        if !self.certificate.is_empty() || !self.certificate_path.is_empty() {
            conflicts.push("certificate is unavailable in reality");
        }
        if !matches!(self.client_authentication.as_str(), "" | "no")
            || !self.client_certificate.is_empty()
            || !self.client_certificate_path.is_empty()
            || !self.client_certificate_sha256.is_empty()
            || !self.client_certificate_public_key_sha256.is_empty()
        {
            conflicts.push("client authentication is unavailable in reality");
        }
        if !self.key.is_empty() || !self.key_path.is_empty() {
            conflicts.push("key is unavailable in reality");
        }
        if self.ech_enabled {
            conflicts.push("Reality is conflict with ECH");
        }
        if self.kernel_tx || self.kernel_rx {
            conflicts.push(
                "tls kernel_tx/kernel_rx (kTLS) cannot be combined with reality \
                 (kTLS over REALITY unimplemented)",
            );
        }
        conflicts
    }
}

#[derive(Debug, Clone, Default)]
pub struct InboundRealityOptions {
    pub enabled: bool,
    pub handshake_server: String,
    pub handshake_server_port: u16,
    pub handshake_dialer: crate::DialerOptions,
    pub private_key: String,
    pub short_id: Vec<String>,
    pub max_time_difference: Option<String>,
}

/// CertificateOptions stable fields (option/certificate.go),
/// Phase 2b: definition in common, option re-exports.
#[derive(Debug, Clone, Default)]
pub struct CertificateOptions {
    pub store: Option<String>,
    pub certificate: Vec<String>,
    pub certificate_path: Vec<String>,
    pub certificate_directory_path: Vec<String>,
}

impl CertificateOptions {
    pub fn store_kind(&self) -> &str {
        self.store.as_deref().unwrap_or("system")
    }
    pub fn has_custom_roots(&self) -> bool {
        !self.certificate.is_empty()
            || !self.certificate_path.is_empty()
            || !self.certificate_directory_path.is_empty()
    }
}

/// Random bytes (moved from tls13 in Phase 2b; not TLS domain).
pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

#[cfg(test)]
mod h2_window_tests {
    use super::*;

    #[test]
    fn unset_and_zero_use_official_stream_default() {
        assert_eq!(
            h2_receive_windows(None, None),
            (
                DEFAULT_H2_STREAM_RECEIVE_WINDOW,
                DEFAULT_H2_CONNECTION_RECEIVE_WINDOW
            )
        );
        assert_eq!(h2_receive_windows(Some(0), Some(0)).0, 4 << 20);
    }

    #[test]
    fn explicit_values_win_and_clamp() {
        assert_eq!(
            h2_receive_windows(Some(1_000_000), Some(2_000_000)),
            (1_000_000, 2_000_000)
        );
        assert_eq!(
            h2_receive_windows(Some(u64::MAX), Some(u64::MAX)),
            (i32::MAX as u32, i32::MAX as u32)
        );
    }
}
