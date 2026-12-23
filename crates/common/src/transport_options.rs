//! V2Ray transport + multiplex declarations
//! (option/v2ray_transport.go, option/multiplex.go;
//! xhttp is the SBR extension option/v2rayxhttp.go).
//! Sunk from option (Builder convergence B4): the
//! transport domain consumes the stable types from
//! common; option parses JSON into them and re-exports
//! the old paths.

use crate::{DialerOptions, DomainResolver, TlsOptions};

/// InboundMultiplexOptions (option/multiplex.go).
#[derive(Debug, Clone, Default)]
pub struct InboundMultiplexOptions {
    pub enabled: bool,
    pub padding: bool,
    pub brutal_enabled: bool,
    pub brutal_up_mbps: i64,
    pub brutal_down_mbps: i64,
}

/// OutboundMultiplexOptions (option/multiplex.go).
#[derive(Debug, Clone, Default)]
pub struct MultiplexOptions {
    pub enabled: bool,
    pub protocol: String,
    pub max_connections: i64,
    pub min_streams: i64,
    pub max_streams: i64,
    pub padding: bool,
    pub brutal_enabled: bool,
    pub brutal_up_mbps: i64,
    pub brutal_down_mbps: i64,
}

/// V2RayTransportOptions (option/v2ray_transport.go; xhttp is an
/// SBR extension, option/v2rayxhttp.go in the SBR branch).
#[derive(Debug, Clone)]
pub enum Transport {
    WebSocket {
        path: Option<String>,
        headers: Vec<(String, String)>,
        max_early_data: u32,
        early_data_header_name: String,
    },
    Http {
        host: Vec<String>,
        path: String,
        method: String,
        headers: Vec<(String, String)>,
        idle_timeout: String,
        ping_timeout: String,
    },
    Quic,
    Grpc {
        service_name: String,
        idle_timeout: String,
        ping_timeout: String,
        permit_without_stream: bool,
    },
    HttpUpgrade {
        host: String,
        path: String,
        headers: Vec<(String, String)>,
    },
    XHttp(Box<XHttpOptions>),
}

/// SBR V2RayXHTTPOptions (option/v2rayxhttp.go), all fields.
#[derive(Debug, Clone, Default)]
pub struct XHttpOptions {
    pub host: Vec<String>,
    pub path: String,
    pub mode: String,
    pub headers: Vec<(String, String)>,
    pub x_padding_bytes: (i64, i64),
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub session_id_table: String,
    pub session_id_length: (i64, i64),
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: (i64, i64),
    pub server_max_header_bytes: i64,
    pub uplink_http_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: (i64, i64),
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: (i64, i64),
    pub sc_min_posts_interval_ms: (i64, i64),
    pub user_agent: String,
    pub xmux: Option<XHttpXmuxOptions>,
    pub download_settings: Option<Box<XHttpDownloadOptions>>,
    /// XHTTP/3 QUIC congestion: "" / "bbr" / "reno" /
    /// "force-brutal" (option/v2rayxhttp.go QuicCongestion).
    pub quic_congestion: String,
    /// force-brutal send bandwidth, bytes/s (>= 65536).
    pub quic_up: u64,
}

impl XHttpOptions {
    /// download_settings present and not disabled
    /// (V2RayXHTTPDownloadOptions.IsEnabled).
    pub fn download_enabled(&self) -> bool {
        self.download_settings
            .as_ref()
            .is_some_and(|d| d.enabled != Some(false))
    }
}

/// V2RayXHTTPXmuxOptions (option/v2rayxhttp.go). All-zero means
/// Xray defaults (transport/v2rayxhttp/config.go): max_connections
/// 3, h_max_request_times 600-900, h_max_reusable_secs 1800-3000.
#[derive(Debug, Clone, Default)]
pub struct XHttpXmuxOptions {
    pub max_concurrency: (i64, i64),
    pub max_connections: (i64, i64),
    pub c_max_reuse_times: (i64, i64),
    pub h_max_request_times: (i64, i64),
    pub h_max_reusable_secs: (i64, i64),
    /// Seconds; 0 = default (H2 45 / H3 10), negative = off.
    pub h_keep_alive_period: i64,
}

/// V2RayXHTTPDownloadOptions (option/v2rayxhttp.go): the download
/// (GET stream-down) leg dials its own server/tls/dialer with its
/// own nested XHTTP parameters (not inherited from the upload
/// config); empty server/server_port reuse the upload address, an
/// all-empty dialer reuses the upload dialer
/// (transport/v2rayxhttp/xhttp.go newDownloadEndpoint).
#[derive(Debug, Clone, Default)]
pub struct XHttpDownloadOptions {
    pub enabled: Option<bool>,
    pub server: String,
    pub server_port: u16,
    pub tls: Option<TlsOptions>,
    pub detour: Option<String>,
    pub domain_resolver: Option<DomainResolver>,
    pub dialer: DialerOptions,
    pub options: XHttpOptions,
}

impl Transport {
    pub fn type_name(&self) -> &'static str {
        match self {
            Transport::WebSocket { .. } => "ws",
            Transport::Http { .. } => "http",
            Transport::Quic => "quic",
            Transport::Grpc { .. } => "grpc",
            Transport::HttpUpgrade { .. } => "httpupgrade",
            Transport::XHttp(_) => "xhttp",
        }
    }
}
