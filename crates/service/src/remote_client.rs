//! Remote command client: outbound control of another
//! sing-box instance's api service (`daemon.StartedService`),
//! the client half of `service/api`.
//!
//! Reference (official sing-box): `experimental/libbox`
//! `command_client_remote.go` (`NewRemoteCommandClient` with
//! `RemoteConnectionOptions{URL, Secret}`) dials the remote
//! api service over gRPC; the same listener also serves
//! gRPC-Web (`service/api` web bridge, dashboard and
//! graphical-client Remote Control share listen/secret/TLS).
//! This client speaks gRPC-Web over HTTP/1.1
//! (`application/grpc-web+proto`, 5-byte frame header,
//! trailer frame carrying `grpc-status`/`grpc-message`)
//! instead of native gRPC/h2: one request per method call,
//! server-streaming `Subscribe*` methods read their first
//! frame (bounded multi-frame for `SubscribeLog`) and then
//! disconnect, so callers poll snapshots the way the local
//! command-client shim already polls. Field numbers follow
//! `daemon/started_service.proto`; no Go code is copied.
//!
//! URL semantics match the official remote client: no
//! scheme defaults to `http` (plaintext, port 80), `https`
//! is TLS with SNI = host and system-root verification
//! (port 443), any other scheme is an error, a missing host
//! is an error. A non-empty secret is sent as
//! `authorization: Bearer <secret>` on every request; the
//! secret is never logged, echoed in errors, or shown by
//! `Debug`.
//!
//! Everything is blocking std IO (the hub dispatch layer is
//! synchronous) with bounded connect/read timeouts and a
//! bounded response size.

use crate::service_runtime::proto_wire::{self, FieldValue};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Per-address connect budget (shared across resolved
/// addresses) and per-call read budget. `URLTest` runs a
/// real probe on the remote side, so it gets a longer but
/// still bounded read budget.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const URLTEST_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Response bounds: head, single frame, decoded body.
const MAX_HEAD: usize = 64 * 1024;
const MAX_FRAME: usize = 16 * 1024 * 1024;
const MAX_BODY: usize = 32 * 1024 * 1024;

/// Why a remote call failed. The variants are kept distinct
/// so hosts can tell "fix the secret" from "server
/// unreachable" from "TLS broken"; messages never contain
/// the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteError {
    /// URL does not parse under the remote-client rules.
    InvalidUrl(String),
    /// Caller argument invalid before any IO (empty
    /// group/mode/id, secret with control characters).
    InvalidArgument(String),
    /// DNS resolution or TCP connect failed, or the read
    /// timed out waiting for the remote instance.
    Unreachable(String),
    /// TLS setup/handshake/verification failed.
    Tls(String),
    /// The remote instance rejected the secret
    /// (gRPC status 16 Unauthenticated, or HTTP 401/403).
    Auth(String),
    /// The remote instance answered with a non-zero gRPC
    /// status other than Unauthenticated.
    Grpc { status: i32, message: String },
    /// The peer answered something that is not gRPC-Web
    /// over HTTP/1.1 (bad head, oversized/compressed frame,
    /// truncated body, non-200 HTTP status).
    Protocol(String),
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RemoteError::InvalidUrl(message) => write!(f, "invalid remote URL: {message}"),
            RemoteError::InvalidArgument(message) => write!(f, "{message}"),
            RemoteError::Unreachable(message) => {
                write!(f, "remote instance unreachable: {message}")
            }
            RemoteError::Tls(message) => write!(f, "remote TLS failed: {message}"),
            RemoteError::Auth(message) => {
                write!(
                    f,
                    "remote authentication failed (check the secret): {message}"
                )
            }
            RemoteError::Grpc { status, message } => {
                write!(f, "remote error (grpc-status {status}): {message}")
            }
            RemoteError::Protocol(message) => {
                write!(f, "remote protocol error: {message}")
            }
        }
    }
}

impl std::error::Error for RemoteError {}

type Result<T> = std::result::Result<T, RemoteError>;

/// Parsed remote endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTarget {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl RemoteTarget {
    /// `host:port` for the HTTP `Host` header (IPv6 hosts
    /// bracketed).
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Parse a remote URL with the official semantics: no
/// scheme means `http`; `http` defaults to port 80,
/// `https` to 443; other schemes and a missing host are
/// errors. Any path/query/fragment is ignored (the api
/// service is mounted at the root), as is userinfo.
pub fn parse_remote_url(url: &str) -> Result<RemoteTarget> {
    let invalid = |message: &str| RemoteError::InvalidUrl(message.to_string());
    let url = url.trim();
    if url.is_empty() {
        return Err(invalid("URL is empty"));
    }
    if url.chars().any(|c| c.is_control() || c == ' ') {
        return Err(invalid("URL contains whitespace or control characters"));
    }
    let (tls, rest) = match url.split_once("://") {
        Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
            "http" => (false, rest),
            "https" => (true, rest),
            other => {
                return Err(RemoteError::InvalidUrl(format!(
                    "unsupported scheme {other:?} (expected http or https)"
                )))
            }
        },
        None => {
            // `scheme:opaque` without `//` (e.g. `ftp:host`)
            // is a scheme we do not support, not a host; but
            // `host:port` also contains a colon. A colon
            // whose tail starts with a digit, or a head that
            // looks like a hostname/IP, is host:port.
            if let Some((head, tail)) = url.split_once(':') {
                let head_is_scheme = !head.is_empty()
                    && head
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                    && head.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    && !head.contains('.')
                    && !tail.starts_with(|c: char| c.is_ascii_digit());
                if head_is_scheme {
                    return Err(RemoteError::InvalidUrl(format!(
                        "unsupported scheme {:?} (expected http or https)",
                        head.to_ascii_lowercase()
                    )));
                }
            }
            (false, url)
        }
    };
    // Authority ends at the first path/query/fragment mark.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Userinfo is not part of the remote options; drop it
    // like URL parsing does (the secret travels separately).
    let authority = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    if authority.is_empty() {
        return Err(invalid("missing host"));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, tail)) = bracketed.split_once(']') else {
            return Err(invalid("unterminated IPv6 host"));
        };
        let port = match tail.strip_prefix(':') {
            Some(port) => Some(parse_port(port)?),
            None if tail.is_empty() => None,
            None => return Err(invalid("unexpected characters after IPv6 host")),
        };
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(invalid("IPv6 hosts must be bracketed, e.g. [::1]:8080"));
        }
        (host.to_string(), Some(parse_port(port)?))
    } else {
        (authority.to_string(), None)
    };
    if host.is_empty() {
        return Err(invalid("missing host"));
    }
    Ok(RemoteTarget {
        tls,
        host,
        port: port.unwrap_or(if tls { 443 } else { 80 }),
    })
}

fn parse_port(text: &str) -> Result<u16> {
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(RemoteError::InvalidUrl(format!("invalid port {text:?}"))),
        Ok(port) => Ok(port),
    }
}

// ---------------------------------------------------------------------
// Typed snapshot records (daemon/started_service.proto shapes).
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RemoteGroupItem {
    pub tag: String,
    pub type_name: String,
    /// Unix seconds of the last urltest, 0 when never tested.
    pub url_test_time: i64,
    /// Last urltest delay in ms, 0 when never tested/failed.
    pub url_test_delay: i32,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RemoteGroup {
    pub tag: String,
    pub type_name: String,
    pub selectable: bool,
    pub selected: String,
    pub is_expand: bool,
    pub items: Vec<RemoteGroupItem>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RemoteStatus {
    pub memory: u64,
    pub goroutines: i32,
    pub connections_in: i32,
    pub connections_out: i32,
    pub traffic_available: bool,
    /// Bytes in the last interval.
    pub uplink: i64,
    pub downlink: i64,
    pub uplink_total: i64,
    pub downlink_total: i64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RemoteConnection {
    pub id: String,
    pub inbound: String,
    pub network: String,
    pub source: String,
    pub destination: String,
    pub domain: String,
    pub rule: String,
    pub outbound: String,
    /// Outbound chain, outermost first (`chainList`).
    pub chain: Vec<String>,
    /// Unix milliseconds (`createdAt`).
    pub created_at: i64,
    pub uplink_total: i64,
    pub downlink_total: i64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RemoteLog {
    /// daemon LogLevel enum: 0 panic .. 6 trace.
    pub level: i32,
    pub message: String,
}

impl RemoteLog {
    pub fn level_name(&self) -> &'static str {
        match self.level {
            0 => "panic",
            1 => "fatal",
            2 => "error",
            3 => "warn",
            4 => "info",
            5 => "debug",
            _ => "trace",
        }
    }
}

/// One full poll of the remote instance: every
/// `Subscribe*` first frame plus the unary getters.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RemoteSnapshot {
    pub version: String,
    pub api_version: i32,
    /// Unix seconds (`GetStartedAt`).
    pub started_at: i64,
    pub clash_modes: Vec<String>,
    pub clash_mode_current: String,
    pub groups: Vec<RemoteGroup>,
    pub status: RemoteStatus,
    pub connections: Vec<RemoteConnection>,
    pub logs: Vec<RemoteLog>,
}

// ---------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------

/// Blocking gRPC-Web client for one remote instance. Each
/// method call opens a fresh connection (the api service is
/// stateless per request; streaming methods disconnect
/// after the frames they need).
pub struct RemoteClient {
    target: RemoteTarget,
    secret: String,
}

impl fmt::Debug for RemoteClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The secret must never reach a log line.
        f.debug_struct("RemoteClient")
            .field("target", &self.target)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl RemoteClient {
    /// Parse the URL and validate the secret; no IO yet
    /// (call `snapshot`/`version` to probe reachability and
    /// authentication).
    pub fn new(url: &str, secret: &str) -> Result<Self> {
        let target = parse_remote_url(url)?;
        if secret.chars().any(|c| c.is_control()) {
            return Err(RemoteError::InvalidArgument(
                "secret contains control characters".into(),
            ));
        }
        Ok(RemoteClient {
            target,
            secret: secret.to_string(),
        })
    }

    pub fn target(&self) -> &RemoteTarget {
        &self.target
    }

    // -- unary getters ---------------------------------------------

    pub fn version(&self) -> Result<(String, i32)> {
        let frame = self.unary("GetVersion", &[])?;
        Ok(parse_version(&frame))
    }

    pub fn started_at(&self) -> Result<i64> {
        let frame = self.unary("GetStartedAt", &[])?;
        Ok(proto_wire::Reader::new(&frame)
            .varint_field(1)
            .map(|v| v as i64)
            .unwrap_or_default())
    }

    /// `(mode list, current mode)`. A remote instance with
    /// no clash mode configured answers NotFound; that is
    /// reported as an empty list rather than an error, so
    /// snapshots still work against it.
    pub fn clash_mode_status(&self) -> Result<(Vec<String>, String)> {
        match self.unary("GetClashModeStatus", &[]) {
            Ok(frame) => Ok(parse_clash_mode_status(&frame)),
            Err(RemoteError::Grpc { status: 5, .. }) => Ok((Vec::new(), String::new())),
            Err(error) => Err(error),
        }
    }

    // -- unary commands --------------------------------------------

    pub fn set_clash_mode(&self, mode: &str) -> Result<()> {
        require_non_empty(mode, "mode")?;
        // ClashMode{mode = 3}.
        let mut payload = Vec::new();
        proto_wire::string(&mut payload, 3, mode);
        self.unary("SetClashMode", &payload)?;
        Ok(())
    }

    pub fn select_outbound(&self, group: &str, outbound: &str) -> Result<()> {
        require_non_empty(group, "group")?;
        require_non_empty(outbound, "outbound")?;
        // SelectOutboundRequest{groupTag = 1, outboundTag = 2}.
        let mut payload = Vec::new();
        proto_wire::string(&mut payload, 1, group);
        proto_wire::string(&mut payload, 2, outbound);
        self.unary("SelectOutbound", &payload)?;
        Ok(())
    }

    pub fn url_test(&self, group: &str) -> Result<()> {
        require_non_empty(group, "group")?;
        // URLTestRequest{outboundTag = 1}.
        let mut payload = Vec::new();
        proto_wire::string(&mut payload, 1, group);
        self.call(
            "URLTest",
            &payload,
            CallSpec {
                max_frames: 1,
                early_exit: false,
                partial_wait: None,
                read_timeout: URLTEST_READ_TIMEOUT,
            },
        )?;
        Ok(())
    }

    pub fn close_connection(&self, id: &str) -> Result<()> {
        require_non_empty(id, "connection id")?;
        // CloseConnectionRequest{id = 1}.
        let mut payload = Vec::new();
        proto_wire::string(&mut payload, 1, id);
        self.unary("CloseConnection", &payload)?;
        Ok(())
    }

    pub fn close_all_connections(&self) -> Result<()> {
        self.unary("CloseAllConnections", &[])?;
        Ok(())
    }

    pub fn clear_logs(&self) -> Result<()> {
        self.unary("ClearLogs", &[])?;
        Ok(())
    }

    // -- streaming first frames -------------------------------------

    pub fn groups(&self) -> Result<Vec<RemoteGroup>> {
        let frame = self.first_frame("SubscribeGroups", &[])?;
        Ok(parse_groups(&frame))
    }

    pub fn status(&self) -> Result<RemoteStatus> {
        // SubscribeStatusRequest{interval = 1} nanoseconds.
        let mut payload = Vec::new();
        proto_wire::int64(&mut payload, 1, 1_000_000_000);
        let frame = self.first_frame("SubscribeStatus", &payload)?;
        Ok(parse_status(&frame))
    }

    pub fn connections(&self) -> Result<Vec<RemoteConnection>> {
        // SubscribeConnectionsRequest{interval = 1} nanoseconds.
        let mut payload = Vec::new();
        proto_wire::int64(&mut payload, 1, 1_000_000_000);
        let frame = self.first_frame("SubscribeConnections", &payload)?;
        Ok(parse_connections(&frame))
    }

    /// Read up to `max_frames` `SubscribeLog` frames. The
    /// first frame is the saved-lines reset; later frames
    /// are live entries. Once at least one frame arrived,
    /// waiting longer than `partial_wait` for the next one
    /// returns what was collected instead of timing out.
    pub fn logs(&self, max_frames: usize, partial_wait: Duration) -> Result<Vec<RemoteLog>> {
        let frames = self.call(
            "SubscribeLog",
            &[],
            CallSpec {
                max_frames: max_frames.max(1),
                early_exit: true,
                partial_wait: Some(partial_wait),
                read_timeout: READ_TIMEOUT,
            },
        )?;
        let mut logs = Vec::new();
        for frame in &frames {
            let (entries, reset) = parse_log_frame(frame);
            if reset {
                logs.clear();
            }
            logs.extend(entries);
        }
        Ok(logs)
    }

    /// Full snapshot: version first (the authentication /
    /// reachability probe), then the rest sequentially.
    pub fn snapshot(&self) -> Result<RemoteSnapshot> {
        let (version, api_version) = self.version()?;
        let started_at = self.started_at()?;
        let (clash_modes, clash_mode_current) = self.clash_mode_status()?;
        let groups = self.groups()?;
        let status = self.status()?;
        let connections = self.connections()?;
        // One frame is the saved-lines reset; polling
        // re-reads it, so no need to wait for live entries.
        let logs = self.logs(1, Duration::ZERO)?;
        Ok(RemoteSnapshot {
            version,
            api_version,
            started_at,
            clash_modes,
            clash_mode_current,
            groups,
            status,
            connections,
            logs,
        })
    }

    // -- transport ---------------------------------------------------

    fn unary(&self, method: &str, payload: &[u8]) -> Result<Vec<u8>> {
        let frames = self.call(
            method,
            payload,
            CallSpec {
                max_frames: 1,
                early_exit: false,
                partial_wait: None,
                read_timeout: READ_TIMEOUT,
            },
        )?;
        // Empty-response methods (google.protobuf.Empty)
        // still send one (empty) data frame over gRPC-Web;
        // tolerate its absence.
        Ok(frames.into_iter().next().unwrap_or_default())
    }

    fn first_frame(&self, method: &str, payload: &[u8]) -> Result<Vec<u8>> {
        let frames = self.call(
            method,
            payload,
            CallSpec {
                max_frames: 1,
                early_exit: true,
                partial_wait: None,
                read_timeout: READ_TIMEOUT,
            },
        )?;
        frames.into_iter().next().ok_or_else(|| {
            RemoteError::Protocol(format!("{method}: stream closed without a frame"))
        })
    }

    fn call(&self, method: &str, payload: &[u8], spec: CallSpec) -> Result<Vec<Vec<u8>>> {
        let mut stream = self.connect()?;
        let request = self.request_bytes(method, payload);
        stream.set_timeouts(Some(READ_TIMEOUT), Some(READ_TIMEOUT));
        stream.write_all(&request).map_err(|error| {
            RemoteError::Unreachable(format!(
                "sending request to {} failed: {error}",
                self.target.authority()
            ))
        })?;
        let _ = stream.flush();
        read_grpc_web_response(&mut stream, &self.target, spec)
    }

    fn request_bytes(&self, method: &str, payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(5 + payload.len());
        body.push(0x00);
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload);
        let mut head = format!(
            "POST /daemon.StartedService/{method} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/grpc-web+proto\r\n\
             Accept: application/grpc-web+proto\r\n\
             X-Grpc-Web: 1\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n",
            self.target.authority(),
            body.len()
        );
        if !self.secret.is_empty() {
            head.push_str(&format!("authorization: Bearer {}\r\n", self.secret));
        }
        head.push_str("\r\n");
        let mut request = head.into_bytes();
        request.extend_from_slice(&body);
        request
    }

    fn connect(&self) -> Result<RemoteStream> {
        let authority = self.target.authority();
        let addresses: Vec<_> = (self.target.host.as_str(), self.target.port)
            .to_socket_addrs()
            .map_err(|error| {
                RemoteError::Unreachable(format!("cannot resolve {}: {error}", self.target.host))
            })?
            .collect();
        if addresses.is_empty() {
            return Err(RemoteError::Unreachable(format!(
                "cannot resolve {}: no addresses",
                self.target.host
            )));
        }
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let mut last_error = None;
        let mut socket = None;
        for address in addresses {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            // net::connect_tcp_std applies the process dialer
            // options (Android socket protector / netns), so
            // the remote instance is reached outside the TUN
            // like other direct control-plane dials.
            match net::connect_tcp_std(address, remaining) {
                Ok(connected) => {
                    socket = Some(connected);
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        let socket = socket.ok_or_else(|| {
            RemoteError::Unreachable(format!(
                "connect to {authority} failed: {}",
                last_error
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "timed out".into())
            ))
        })?;
        let _ = socket.set_nodelay(true);
        if !self.target.tls {
            return Ok(RemoteStream::Plain(socket));
        }
        self.tls_handshake(socket)
    }

    fn tls_handshake(&self, mut socket: std::net::TcpStream) -> Result<RemoteStream> {
        let roots = tls::cert_store::default_roots().map_err(|error| {
            RemoteError::Tls(format!("loading system root certificates: {error}"))
        })?;
        let root_store = tls::cert_store::root_cert_store(&roots);
        if root_store.is_empty() {
            return Err(RemoteError::Tls(
                "no system root certificates available for verification".into(),
            ));
        }
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| RemoteError::Tls(error.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
        // gRPC-Web here is HTTP/1.1; do not offer h2.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        // SNI = host (IP hosts verify against IP SANs).
        let server_name = rustls::pki_types::ServerName::try_from(self.target.host.clone())
            .map_err(|_| {
                RemoteError::Tls(format!(
                    "host {:?} is not a valid TLS server name",
                    self.target.host
                ))
            })?;
        let mut connection = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|error| RemoteError::Tls(error.to_string()))?;
        let _ = socket.set_read_timeout(Some(CONNECT_TIMEOUT));
        let _ = socket.set_write_timeout(Some(CONNECT_TIMEOUT));
        while connection.is_handshaking() {
            connection.complete_io(&mut socket).map_err(|error| {
                RemoteError::Tls(format!(
                    "handshake with {} failed: {error}",
                    self.target.authority()
                ))
            })?;
        }
        Ok(RemoteStream::Tls(Box::new(rustls::StreamOwned::new(
            connection, socket,
        ))))
    }
}

fn require_non_empty(value: &str, name: &str) -> Result<()> {
    if value.is_empty() {
        return Err(RemoteError::InvalidArgument(format!(
            "{name} must not be empty"
        )));
    }
    Ok(())
}

enum RemoteStream {
    Plain(std::net::TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>>),
}

impl RemoteStream {
    fn set_timeouts(&mut self, read: Option<Duration>, write: Option<Duration>) {
        let socket = match self {
            RemoteStream::Plain(socket) => socket,
            RemoteStream::Tls(stream) => &mut stream.sock,
        };
        let _ = socket.set_read_timeout(read);
        let _ = socket.set_write_timeout(write);
    }
}

impl Read for RemoteStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            RemoteStream::Plain(socket) => socket.read(buf),
            RemoteStream::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for RemoteStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            RemoteStream::Plain(socket) => socket.write(buf),
            RemoteStream::Tls(stream) => stream.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            RemoteStream::Plain(socket) => socket.flush(),
            RemoteStream::Tls(stream) => stream.flush(),
        }
    }
}

// ---------------------------------------------------------------------
// HTTP/1.1 + gRPC-Web response reading
// ---------------------------------------------------------------------

struct CallSpec {
    max_frames: usize,
    /// Return as soon as `max_frames` data frames arrived
    /// (streaming methods) instead of waiting for the
    /// trailer frame (unary methods).
    early_exit: bool,
    /// After the first frame, give up waiting for more
    /// after this long and return what arrived.
    partial_wait: Option<Duration>,
    read_timeout: Duration,
}

fn read_grpc_web_response(
    stream: &mut RemoteStream,
    target: &RemoteTarget,
    spec: CallSpec,
) -> Result<Vec<Vec<u8>>> {
    let deadline = Instant::now() + spec.read_timeout;
    let mut raw = Vec::new();
    let head_end = loop {
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > MAX_HEAD {
            return Err(RemoteError::Protocol("response head exceeds 64 KiB".into()));
        }
        match read_more(stream, &mut raw, deadline, target)? {
            true => {}
            false => {
                return Err(RemoteError::Protocol(format!(
                    "connection to {} closed before a response head",
                    target.authority()
                )))
            }
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let (status, headers) = parse_http_head(&head)?;
    if status == 401 || status == 403 {
        return Err(RemoteError::Auth(format!(
            "HTTP {status} from {}",
            target.authority()
        )));
    }
    if status != 200 {
        return Err(RemoteError::Protocol(format!(
            "HTTP {status} from {} (expected a gRPC-Web api service)",
            target.authority()
        )));
    }
    // Trailers-only response: grpc-status in the headers.
    let mut trailer: Option<(i32, String)> = headers
        .iter()
        .find(|(name, _)| name == "grpc-status")
        .map(|(_, value)| {
            let message = headers
                .iter()
                .find(|(name, _)| name == "grpc-message")
                .map(|(_, value)| percent_decode(value))
                .unwrap_or_default();
            (value.trim().parse::<i32>().unwrap_or(2), message)
        });

    let mut decoder = BodyDecoder::new(&headers);
    let mut pending: Vec<u8> = Vec::new();
    let mut decoded_total = 0usize;
    decoder.feed(&raw[head_end..], &mut pending);
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut first_frame_at: Option<Instant> = None;
    let mut eof = false;
    loop {
        // Extract every complete frame already buffered.
        loop {
            match extract_frame(&mut pending)? {
                Some(Frame::Data(payload)) => {
                    if first_frame_at.is_none() {
                        first_frame_at = Some(Instant::now());
                    }
                    if frames.len() < spec.max_frames {
                        frames.push(payload);
                    }
                }
                Some(Frame::Trailer(status, message)) => trailer = Some((status, message)),
                None => break,
            }
        }
        if let Some((status, message)) = &trailer {
            if *status != 0 {
                return Err(grpc_status_error(*status, message.clone()));
            }
            return Ok(frames);
        }
        if spec.early_exit && frames.len() >= spec.max_frames {
            return Ok(frames);
        }
        if decoder.done() || eof {
            break;
        }
        // Effective deadline: the overall read budget, cut
        // short by the partial-wait once a frame arrived.
        let mut effective = deadline;
        if let (Some(wait), Some(first)) = (spec.partial_wait, first_frame_at) {
            effective = effective.min(first + wait);
        }
        let mut chunk = Vec::new();
        match read_more(stream, &mut chunk, effective, target) {
            Ok(true) => {
                decoded_total += chunk.len();
                if decoded_total > MAX_BODY {
                    return Err(RemoteError::Protocol("response body exceeds 32 MiB".into()));
                }
                decoder.feed(&chunk, &mut pending);
            }
            Ok(false) => eof = true,
            Err(error) => {
                // Partial-wait expiry with frames in hand is
                // a normal bounded-log return, not a failure.
                if spec.partial_wait.is_some() && !frames.is_empty() {
                    return Ok(frames);
                }
                return Err(error);
            }
        }
    }
    // Body ended without a trailer frame. Accept frames
    // already received (some bridges just close); an empty
    // answer is a protocol error.
    if frames.is_empty() {
        return Err(RemoteError::Protocol(format!(
            "empty response from {} (no gRPC-Web frames)",
            target.authority()
        )));
    }
    Ok(frames)
}

/// Read once into `buf` before `deadline`. `Ok(false)` is
/// a clean EOF.
fn read_more(
    stream: &mut RemoteStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
    target: &RemoteTarget,
) -> Result<bool> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(RemoteError::Unreachable(format!(
            "timed out waiting for {} to respond",
            target.authority()
        )));
    }
    stream.set_timeouts(Some(remaining), None);
    let mut chunk = [0u8; 16 * 1024];
    match stream.read(&mut chunk) {
        Ok(0) => Ok(false),
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            Ok(true)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err(RemoteError::Unreachable(format!(
                "timed out waiting for {} to respond",
                target.authority()
            )))
        }
        Err(error) => Err(RemoteError::Unreachable(format!(
            "reading from {} failed: {error}",
            target.authority()
        ))),
    }
}

fn parse_http_head(head: &str) -> Result<(u16, Vec<(String, String)>)> {
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(RemoteError::Protocol(format!(
            "unexpected response line {status_line:?}"
        )));
    }
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            RemoteError::Protocol(format!("unexpected response line {status_line:?}"))
        })?;
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    Ok((status, headers))
}

enum Frame {
    Data(Vec<u8>),
    Trailer(i32, String),
}

/// Pop one complete gRPC-Web frame from `pending`, if
/// buffered. Flag bit 0x80 marks the trailer frame; bit
/// 0x01 (compressed) is rejected because we never offer
/// `grpc-accept-encoding`.
fn extract_frame(pending: &mut Vec<u8>) -> Result<Option<Frame>> {
    if pending.len() < 5 {
        return Ok(None);
    }
    let flag = pending[0];
    let len = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as usize;
    if len > MAX_FRAME {
        return Err(RemoteError::Protocol(format!(
            "gRPC-Web frame of {len} bytes exceeds the 16 MiB bound"
        )));
    }
    if pending.len() < 5 + len {
        return Ok(None);
    }
    let payload: Vec<u8> = pending.drain(..5 + len).skip(5).collect();
    if flag & 0x01 != 0 {
        return Err(RemoteError::Protocol(
            "compressed gRPC-Web frame (compression was not offered)".into(),
        ));
    }
    if flag & 0x80 != 0 {
        Ok(Some(parse_trailer(&payload)))
    } else {
        Ok(Some(Frame::Data(payload)))
    }
}

/// Trailer frame payload: `key: value` lines, message
/// percent-encoded per the gRPC spec.
fn parse_trailer(payload: &[u8]) -> Frame {
    let text = String::from_utf8_lossy(payload);
    let mut status = 2; // Unknown, if the trailer is malformed.
    let mut message = String::new();
    for line in text.split("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "grpc-status" => status = value.trim().parse().unwrap_or(2),
                "grpc-message" => message = percent_decode(value.trim()),
                _ => {}
            }
        }
    }
    Frame::Trailer(status, message)
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = if bytes[i] == b'%' && i + 2 < bytes.len() {
            match (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                (Some(hi), Some(lo)) => Some(hi * 16 + lo),
                _ => None,
            }
        } else {
            None
        };
        if let Some(byte) = escaped {
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn grpc_status_error(status: i32, message: String) -> RemoteError {
    if status == 16 {
        RemoteError::Auth(if message.is_empty() {
            "invalid authorization".into()
        } else {
            message
        })
    } else {
        RemoteError::Grpc { status, message }
    }
}

/// Incremental HTTP/1.1 body de-framing: chunked,
/// content-length, or close-delimited.
struct BodyDecoder {
    framing: Framing,
    buf: Vec<u8>,
}

enum Framing {
    Chunked(ChunkState),
    Length(u64),
    Close,
}

enum ChunkState {
    Size,
    Data(usize),
    DataEnd,
    Trailers,
    Done,
}

impl BodyDecoder {
    fn new(headers: &[(String, String)]) -> Self {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let framing = if header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            Framing::Chunked(ChunkState::Size)
        } else if let Some(length) = header("content-length").and_then(|v| v.parse().ok()) {
            Framing::Length(length)
        } else {
            Framing::Close
        };
        BodyDecoder {
            framing,
            buf: Vec::new(),
        }
    }

    fn done(&self) -> bool {
        matches!(
            &self.framing,
            Framing::Chunked(ChunkState::Done) | Framing::Length(0)
        )
    }

    fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) {
        match &mut self.framing {
            Framing::Close => out.extend_from_slice(data),
            Framing::Length(remaining) => {
                let take = (*remaining).min(data.len() as u64) as usize;
                out.extend_from_slice(&data[..take]);
                *remaining -= take as u64;
            }
            Framing::Chunked(_) => {
                self.buf.extend_from_slice(data);
                self.pump_chunks(out);
            }
        }
    }

    fn pump_chunks(&mut self, out: &mut Vec<u8>) {
        loop {
            let Framing::Chunked(state) = &mut self.framing else {
                return;
            };
            match state {
                ChunkState::Size => {
                    let Some(pos) = find_subslice(&self.buf, b"\r\n") else {
                        if self.buf.len() > 8192 {
                            self.framing = Framing::Chunked(ChunkState::Done);
                        }
                        return;
                    };
                    let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
                    self.buf.drain(..pos + 2);
                    let size = line
                        .split(';')
                        .next()
                        .and_then(|hex| usize::from_str_radix(hex.trim(), 16).ok())
                        .unwrap_or(0);
                    self.framing = Framing::Chunked(if size == 0 {
                        ChunkState::Trailers
                    } else {
                        ChunkState::Data(size)
                    });
                }
                ChunkState::Data(remaining) => {
                    if self.buf.is_empty() {
                        return;
                    }
                    let take = (*remaining).min(self.buf.len());
                    out.extend_from_slice(&self.buf[..take]);
                    self.buf.drain(..take);
                    *remaining -= take;
                    if *remaining == 0 {
                        self.framing = Framing::Chunked(ChunkState::DataEnd);
                    }
                }
                ChunkState::DataEnd => {
                    if self.buf.len() < 2 {
                        // A lone '\n' is tolerated.
                        if self.buf.first() == Some(&b'\n') {
                            self.buf.drain(..1);
                            self.framing = Framing::Chunked(ChunkState::Size);
                            continue;
                        }
                        return;
                    }
                    let skip = if &self.buf[..2] == b"\r\n" { 2 } else { 1 };
                    self.buf.drain(..skip);
                    self.framing = Framing::Chunked(ChunkState::Size);
                }
                ChunkState::Trailers => {
                    let Some(pos) = find_subslice(&self.buf, b"\r\n") else {
                        if self.buf.len() > 8192 {
                            self.framing = Framing::Chunked(ChunkState::Done);
                        }
                        return;
                    };
                    let empty = pos == 0;
                    self.buf.drain(..pos + 2);
                    if empty {
                        self.framing = Framing::Chunked(ChunkState::Done);
                        return;
                    }
                }
                ChunkState::Done => return,
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// ---------------------------------------------------------------------
// Proto response parsing (daemon/started_service.proto field numbers)
// ---------------------------------------------------------------------

fn text(value: &FieldValue<'_>) -> String {
    match value {
        FieldValue::Bytes(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        FieldValue::Varint(_) => String::new(),
    }
}

fn varint(value: &FieldValue<'_>) -> i64 {
    match value {
        FieldValue::Varint(v) => *v as i64,
        FieldValue::Bytes(_) => 0,
    }
}

/// Version{version = 1, apiVersion = 2}.
fn parse_version(frame: &[u8]) -> (String, i32) {
    let mut version = String::new();
    let mut api_version = 0;
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        match field {
            1 => version = text(&value),
            2 => api_version = varint(&value) as i32,
            _ => {}
        }
    }
    (version, api_version)
}

/// ClashModeStatus{modeList = 1 (repeated), currentMode = 2}.
fn parse_clash_mode_status(frame: &[u8]) -> (Vec<String>, String) {
    let mut modes = Vec::new();
    let mut current = String::new();
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        match field {
            1 => modes.push(text(&value)),
            2 => current = text(&value),
            _ => {}
        }
    }
    (modes, current)
}

/// Groups{group = 1 (repeated Group)}.
fn parse_groups(frame: &[u8]) -> Vec<RemoteGroup> {
    let mut groups = Vec::new();
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        if field == 1 {
            if let FieldValue::Bytes(bytes) = value {
                groups.push(parse_group(bytes));
            }
        }
    }
    groups
}

/// Group{tag = 1, type = 2, selectable = 3, selected = 4,
/// isExpand = 5, items = 6 (repeated GroupItem)}.
fn parse_group(frame: &[u8]) -> RemoteGroup {
    let mut group = RemoteGroup::default();
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        match field {
            1 => group.tag = text(&value),
            2 => group.type_name = text(&value),
            3 => group.selectable = varint(&value) != 0,
            4 => group.selected = text(&value),
            5 => group.is_expand = varint(&value) != 0,
            6 => {
                if let FieldValue::Bytes(bytes) = value {
                    group.items.push(parse_group_item(bytes));
                }
            }
            _ => {}
        }
    }
    group
}

/// GroupItem{tag = 1, type = 2, urlTestTime = 3,
/// urlTestDelay = 4}.
fn parse_group_item(frame: &[u8]) -> RemoteGroupItem {
    let mut item = RemoteGroupItem::default();
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        match field {
            1 => item.tag = text(&value),
            2 => item.type_name = text(&value),
            3 => item.url_test_time = varint(&value),
            4 => item.url_test_delay = varint(&value) as i32,
            _ => {}
        }
    }
    item
}

/// Status{memory = 1, goroutines = 2, connectionsIn = 3,
/// connectionsOut = 4, trafficAvailable = 5, uplink = 6,
/// downlink = 7, uplinkTotal = 8, downlinkTotal = 9}.
fn parse_status(frame: &[u8]) -> RemoteStatus {
    let mut status = RemoteStatus::default();
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        match field {
            1 => status.memory = varint(&value) as u64,
            2 => status.goroutines = varint(&value) as i32,
            3 => status.connections_in = varint(&value) as i32,
            4 => status.connections_out = varint(&value) as i32,
            5 => status.traffic_available = varint(&value) != 0,
            6 => status.uplink = varint(&value),
            7 => status.downlink = varint(&value),
            8 => status.uplink_total = varint(&value),
            9 => status.downlink_total = varint(&value),
            _ => {}
        }
    }
    status
}

/// ConnectionEvents{events = 1 (repeated ConnectionEvent),
/// reset = 2}. The first frame is the initial state: NEW
/// events for active connections. Closed events (type 2)
/// and events without a connection body are dropped.
fn parse_connections(frame: &[u8]) -> Vec<RemoteConnection> {
    let mut connections = Vec::new();
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        if field != 1 {
            continue;
        }
        let FieldValue::Bytes(event) = value else {
            continue;
        };
        // ConnectionEvent{type = 1, id = 2, connection = 3}.
        let mut event_type = 0i64;
        let mut connection = None;
        let mut event_reader = proto_wire::Reader::new(event);
        while let Some((event_field, _, event_value)) = event_reader.next_field() {
            match event_field {
                1 => event_type = varint(&event_value),
                3 => {
                    if let FieldValue::Bytes(bytes) = event_value {
                        connection = Some(parse_connection(bytes));
                    }
                }
                _ => {}
            }
        }
        if event_type != 2 {
            if let Some(connection) = connection {
                connections.push(connection);
            }
        }
    }
    connections
}

/// Connection{id = 1, inbound = 2, network = 5, source = 6,
/// destination = 7, domain = 8, createdAt = 12,
/// uplinkTotal = 16, downlinkTotal = 17, rule = 18,
/// outbound = 19, chainList = 21 (repeated)}.
fn parse_connection(frame: &[u8]) -> RemoteConnection {
    let mut connection = RemoteConnection::default();
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        match field {
            1 => connection.id = text(&value),
            2 => connection.inbound = text(&value),
            5 => connection.network = text(&value),
            6 => connection.source = text(&value),
            7 => connection.destination = text(&value),
            8 => connection.domain = text(&value),
            12 => connection.created_at = varint(&value),
            16 => connection.uplink_total = varint(&value),
            17 => connection.downlink_total = varint(&value),
            18 => connection.rule = text(&value),
            19 => connection.outbound = text(&value),
            21 => connection.chain.push(text(&value)),
            _ => {}
        }
    }
    connection
}

/// Log{messages = 1 (repeated Message{level = 1,
/// message = 2}), reset = 2}. Returns `(entries, reset)`.
fn parse_log_frame(frame: &[u8]) -> (Vec<RemoteLog>, bool) {
    let mut entries = Vec::new();
    let mut reset = false;
    let mut reader = proto_wire::Reader::new(frame);
    while let Some((field, _, value)) = reader.next_field() {
        match field {
            1 => {
                if let FieldValue::Bytes(bytes) = value {
                    let mut entry = RemoteLog::default();
                    let mut entry_reader = proto_wire::Reader::new(bytes);
                    while let Some((entry_field, _, entry_value)) = entry_reader.next_field() {
                        match entry_field {
                            1 => entry.level = varint(&entry_value) as i32,
                            2 => entry.message = text(&entry_value),
                            _ => {}
                        }
                    }
                    entries.push(entry);
                }
            }
            2 => reset = varint(&value) != 0,
            _ => {}
        }
    }
    (entries, reset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto_wire as pw;

    #[test]
    fn url_semantics() {
        let target = |url: &str| parse_remote_url(url).unwrap();
        // No scheme defaults to http/80.
        assert_eq!(
            target("example.com"),
            RemoteTarget {
                tls: false,
                host: "example.com".into(),
                port: 80
            }
        );
        assert_eq!(target("example.com:8080").port, 8080);
        assert_eq!(target("127.0.0.1:9090").host, "127.0.0.1");
        assert_eq!(target("localhost").port, 80);
        // Explicit schemes and default ports.
        assert_eq!(target("http://example.com").port, 80);
        let https = target("https://example.com");
        assert!(https.tls);
        assert_eq!(https.port, 443);
        assert_eq!(target("https://example.com:8443").port, 8443);
        assert_eq!(target("HTTP://Example.COM:8080").port, 8080);
        // Path/query/fragment/userinfo are not part of the target.
        assert_eq!(
            target("http://user@example.com:8080/dashboard?x=1").host,
            "example.com"
        );
        assert_eq!(target("example.com/dashboard").port, 80);
        // IPv6.
        let v6 = target("http://[::1]:8080");
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.authority(), "[::1]:8080");
        assert_eq!(target("[2001:db8::1]").port, 80);
        // Errors: other scheme, missing host, bad port.
        for bad in [
            "",
            "   ",
            "ftp://example.com",
            "ws://example.com",
            "ftp:example.com",
            "http://",
            "http://:8080",
            "http://example.com:0",
            "http://example.com:99999",
            "http://example.com:abc",
            "::1",
            "exa mple.com",
        ] {
            assert!(
                matches!(parse_remote_url(bad), Err(RemoteError::InvalidUrl(_))),
                "{bad:?} must be invalid: {:?}",
                parse_remote_url(bad)
            );
        }
    }

    #[test]
    fn frame_and_trailer_parsing() {
        let mut pending = Vec::new();
        // Data frame + trailer frame, fed in one buffer.
        pending.extend_from_slice(&[0x00, 0, 0, 0, 3, 1, 2, 3]);
        let trailer = b"grpc-status: 16\r\ngrpc-message: invalid%20authorization%0A\r\n";
        pending.push(0x80);
        pending.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
        pending.extend_from_slice(trailer);
        match extract_frame(&mut pending).unwrap() {
            Some(Frame::Data(payload)) => assert_eq!(payload, vec![1, 2, 3]),
            _ => panic!("expected data frame"),
        }
        match extract_frame(&mut pending).unwrap() {
            Some(Frame::Trailer(status, message)) => {
                assert_eq!(status, 16);
                assert_eq!(message, "invalid authorization\n");
            }
            _ => panic!("expected trailer frame"),
        }
        assert!(extract_frame(&mut pending).unwrap().is_none());
        // Incomplete frame waits for more bytes.
        let mut partial = vec![0x00, 0, 0, 0, 5, 1, 2];
        assert!(extract_frame(&mut partial).unwrap().is_none());
        // Compressed frames are rejected.
        let mut compressed = vec![0x01, 0, 0, 0, 0];
        assert!(matches!(
            extract_frame(&mut compressed),
            Err(RemoteError::Protocol(_))
        ));
        // Oversized frames are rejected from the header alone.
        let mut oversized = vec![0x00];
        oversized.extend_from_slice(&((MAX_FRAME as u32 + 1).to_be_bytes()));
        assert!(matches!(
            extract_frame(&mut oversized),
            Err(RemoteError::Protocol(_))
        ));
        // Status 16 maps to Auth, others to Grpc.
        assert!(matches!(
            grpc_status_error(16, "nope".into()),
            RemoteError::Auth(_)
        ));
        assert!(matches!(
            grpc_status_error(5, "gone".into()),
            RemoteError::Grpc { status: 5, .. }
        ));
    }

    #[test]
    fn chunked_body_decoding() {
        let headers = vec![("transfer-encoding".into(), "chunked".into())];
        let mut decoder = BodyDecoder::new(&headers);
        let mut out = Vec::new();
        // Split across feeds, chunk extensions, trailers.
        decoder.feed(b"5\r\nhel", &mut out);
        decoder.feed(b"lo\r\n6;ext=1\r\n worl", &mut out);
        decoder.feed(b"d\r\n0\r\nx-trailer: 1\r\n\r\n", &mut out);
        assert_eq!(out, b"hello world");
        assert!(decoder.done());
    }

    #[test]
    fn proto_response_parsing() {
        // Version{version, apiVersion}
        let mut frame = Vec::new();
        pw::string(&mut frame, 1, "1.15.0");
        pw::int32(&mut frame, 2, 7);
        assert_eq!(parse_version(&frame), ("1.15.0".to_string(), 7));

        // ClashModeStatus{modeList..., currentMode}
        let mut frame = Vec::new();
        pw::string(&mut frame, 1, "Rule");
        pw::string(&mut frame, 1, "Global");
        pw::string(&mut frame, 2, "Global");
        assert_eq!(
            parse_clash_mode_status(&frame),
            (
                vec!["Rule".to_string(), "Global".to_string()],
                "Global".into()
            )
        );

        // Groups{group: Group{..., items: [GroupItem]}}
        let mut item = Vec::new();
        pw::string(&mut item, 1, "node-a");
        pw::string(&mut item, 2, "vless");
        pw::int64(&mut item, 3, 1_700_000_000);
        pw::int32(&mut item, 4, 42);
        let mut group = Vec::new();
        pw::string(&mut group, 1, "proxy");
        pw::string(&mut group, 2, "selector");
        pw::boolean(&mut group, 3, true);
        pw::string(&mut group, 4, "node-a");
        pw::message(&mut group, 6, &item);
        let mut frame = Vec::new();
        pw::message(&mut frame, 1, &group);
        let groups = parse_groups(&frame);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].selected, "node-a");
        assert!(groups[0].selectable);
        assert_eq!(groups[0].items[0].url_test_delay, 42);
        assert_eq!(groups[0].items[0].url_test_time, 1_700_000_000);

        // Status{...}
        let mut frame = Vec::new();
        pw::uint64(&mut frame, 1, 123_456);
        pw::int32(&mut frame, 3, 2);
        pw::int32(&mut frame, 4, 3);
        pw::boolean(&mut frame, 5, true);
        pw::int64(&mut frame, 6, 100);
        pw::int64(&mut frame, 8, 10_000);
        pw::int64(&mut frame, 9, 20_000);
        let status = parse_status(&frame);
        assert_eq!(status.memory, 123_456);
        assert_eq!(status.connections_in, 2);
        assert_eq!(status.uplink_total, 10_000);
        assert!(status.traffic_available);

        // ConnectionEvents with one NEW and one CLOSED event.
        let mut connection = Vec::new();
        pw::string(&mut connection, 1, "conn-1");
        pw::string(&mut connection, 7, "example.com:443");
        pw::string(&mut connection, 8, "example.com");
        pw::int64(&mut connection, 12, 1_700_000_000_000);
        pw::int64(&mut connection, 16, 500);
        pw::int64(&mut connection, 17, 900);
        pw::string(&mut connection, 18, "rule-1");
        pw::string(&mut connection, 19, "node-a");
        pw::string(&mut connection, 21, "proxy");
        pw::string(&mut connection, 21, "node-a");
        let mut event = Vec::new();
        pw::string(&mut event, 2, "conn-1");
        pw::message(&mut event, 3, &connection);
        let mut closed = Vec::new();
        pw::int32(&mut closed, 1, 2);
        pw::string(&mut closed, 2, "conn-0");
        pw::message(&mut closed, 3, &connection);
        let mut frame = Vec::new();
        pw::message(&mut frame, 1, &event);
        pw::message(&mut frame, 1, &closed);
        pw::boolean(&mut frame, 2, true);
        let connections = parse_connections(&frame);
        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0].domain, "example.com");
        assert_eq!(connections[0].chain, vec!["proxy", "node-a"]);
        assert_eq!(connections[0].uplink_total, 500);

        // Log{messages, reset}
        let mut message = Vec::new();
        pw::int32(&mut message, 1, 4);
        pw::string(&mut message, 2, "started");
        let mut frame = Vec::new();
        pw::message(&mut frame, 1, &message);
        pw::boolean(&mut frame, 2, true);
        let (entries, reset) = parse_log_frame(&frame);
        assert!(reset);
        assert_eq!(entries[0].level_name(), "info");
        assert_eq!(entries[0].message, "started");
    }

    #[test]
    fn secret_never_echoed() {
        let client = RemoteClient::new("example.com:8080", "topsecret").unwrap();
        assert!(!format!("{client:?}").contains("topsecret"));
        let request =
            String::from_utf8_lossy(&client.request_bytes("GetVersion", &[])).into_owned();
        assert!(request.contains("authorization: Bearer topsecret\r\n"));
        assert!(request.starts_with("POST /daemon.StartedService/GetVersion HTTP/1.1\r\n"));
        assert!(request.contains("Content-Type: application/grpc-web+proto\r\n"));
        // Empty secret sends no authorization header.
        let anonymous = RemoteClient::new("example.com", "").unwrap();
        let request =
            String::from_utf8_lossy(&anonymous.request_bytes("GetVersion", &[])).into_owned();
        assert!(!request.contains("authorization"));
        // Control characters in the secret are rejected
        // without echoing it.
        let error = RemoteClient::new("example.com", "bad\r\nsecret").unwrap_err();
        assert!(!error.to_string().contains("bad"));
    }
}
