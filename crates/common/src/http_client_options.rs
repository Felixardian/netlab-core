//! HTTP client declaration (`option/http.go` HTTPClient /
//! HTTPClientOptions reference). Sunk from option
//! (Builder convergence B3): the http-client domain
//! consumes the stable type from common; option parses
//! JSON into it and re-exports the old paths.

use crate::{parse_duration, DialerOptions, DomainResolver, QuicOptions, TlsOptions};

/// One `http_clients[]` entry (`option/http.go` HTTPClient:
/// tag/engine/version/disable_version_fallback/headers +
/// HTTP2/QUIC tuning + outbound TLS + DialerOptions).
///
/// Runtime: `crates/http-client` (common/httpclient): version
/// 0/2 = HTTP/2 with HTTP/1.1 fallback + per-authority fallback
/// memory, version 3 = HTTP/3 racing the HTTP/2 fallback after
/// `fallback_delay` (default 300ms) with broken-authority
/// backoff, version 1 = HTTP/1.1; `disable_version_fallback`
/// pins the version. Engine "apple" is the Darwin
/// URLSession transport (official apple_transport_darwin.go);
/// it errors with the official stub text on non-Apple
/// platforms, and user anchors / SPKI pins are explicit
/// errors until ported.
#[derive(Debug, Clone, Default)]
pub struct HttpClient {
    pub tag: String,
    pub engine: Option<String>,
    pub version: i64,
    pub disable_version_fallback: bool,
    pub headers: Vec<(String, String)>,
    /// option/http.go ConnectionRotationInterval: pooled
    /// HTTP/2/3 connections are retired once the transport
    /// epoch reaches this age (0/unset = never); HTTP/1
    /// rejects a non-zero value at decode.
    pub connection_rotation_interval: Option<String>,
    /// HTTP2Options + QUICOptions flattened (option/http.go);
    /// which fields are accepted depends on `version`.
    pub quic: QuicOptions,
    pub tls: Option<TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: DialerOptions,
    /// Internal (option/http.go DefaultOutbound): the implicit
    /// default client dials through the default outbound
    /// (route.final, else first outbound, else implicit
    /// direct) instead of directly. Never set from JSON.
    pub default_outbound: bool,
    /// Internal (DisableEmptyDirectCheck): legacy
    /// download_detour clients may detour to an empty direct
    /// outbound; explicit http_client detours may not
    /// (common/dialer/detour.go). Never set from JSON.
    pub disable_empty_direct_check: bool,
}

impl HttpClient {
    /// option/http.go HTTPClientOptions.IsEmpty: an empty
    /// inline client means "no explicit client" (the default
    /// transport applies where the caller uses one). The
    /// internal flags do not count, mirroring upstream.
    pub fn is_empty(&self) -> bool {
        self.tag.is_empty()
            && self.engine.is_none()
            && self.version == 0
            && !self.disable_version_fallback
            && self.headers.is_empty()
            && self
                .connection_rotation_interval
                .as_deref()
                .is_none_or(|v| parse_duration(v).is_none_or(|d| d.is_zero()))
            && self.quic.idle_timeout.is_none()
            && self.quic.keep_alive_period.is_none()
            && self.quic.stream_receive_window.is_none()
            && self.quic.connection_receive_window.is_none()
            && self.quic.max_concurrent_streams == 0
            && self.quic.initial_packet_size == 0
            && !self.quic.disable_path_mtu_discovery
            && self.tls.is_none()
            && self.detour.is_none()
            && self.domain_resolver.as_ref().is_none_or(|r| {
                r.server.is_none()
                    && r.strategy.is_none()
                    && !r.disable_cache
                    && r.rewrite_ttl.is_none()
                    && r.timeout.is_none()
                    && !r.disable_optimistic_cache
                    && r.client_subnet.is_none()
            })
            && self.dialer.is_empty()
    }
}

/// `option/http.go` HTTPClientOptions reference: a string is a
/// tag into top-level `http_clients`, an object is an inline
/// client definition (its `tag` field is discarded upstream).
#[derive(Debug, Clone)]
pub enum HttpClientRef {
    Tag(String),
    Inline(Box<HttpClient>),
}

impl HttpClientRef {
    /// A tag reference is never empty (IsEmpty checks Tag
    /// first); an inline client is empty when all fields are.
    pub fn is_empty(&self) -> bool {
        match self {
            HttpClientRef::Tag(_) => false,
            HttpClientRef::Inline(client) => client.is_empty(),
        }
    }
}
