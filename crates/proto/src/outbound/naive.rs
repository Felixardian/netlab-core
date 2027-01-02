//! Naive outbound (NaiveProxy protocol over HTTP/2, or HTTP/3
//! when `quic: true`).
//!
//! Reference (official sing-box):
//! - `option/naive.go` NaiveOutboundOptions.
//! - `protocol/naive/outbound.go`: TLS required + cronet TLS
//!   restrictions (validated in option), username/password,
//!   insecure_concurrency, extra_headers,
//!   stream/connection_receive_window,
//!   connection_rotation_interval, udp_over_tcp (UoT client),
//!   quic + quic_congestion_control; the deprecated
//!   quic_session_receive_window folds into
//!   connection_receive_window in QUIC mode (option layer
//!   resolves it). Official client is cronet-go
//!   (Chromium network stack); the wire protocol is HTTP/2 (or
//!   HTTP/3) CONNECT with NaiveProxy padding, reproduced here
//!   from the server side:
//! - `protocol/naive/inbound.go` ServeHTTP: CONNECT method,
//!   `Padding` request header required, Proxy-Authorization
//!   Basic, destination from :authority, 200 + `Padding`
//!   response header.
//! - `protocol/naive/inbound_conn.go`: generatePaddingHeader
//!   (30-61 chars, first 16 from "!#$()+<>?@[]^`{}" then '~'),
//!   paddingConn framing for the first 8 chunks each direction:
//!   [u16be original length][u8 padding length][data][zero
//!   padding], chunked at 65535.
//! - UoT: sing `common/uot` (magic sp.v2.udp-over-tcp.arpa,
//!   version 2 default; v1 sp.udp-over-tcp.arpa), request
//!   isConnect + socksaddr, u16-length packets (see udp.rs).
//!
//! Deviations (explicit): no Chromium/cronet fingerprinting
//! (TLS ClientHello, HTTP/2 SETTINGS order, priority frames
//! differ); insecure_concurrency is a pool of that many h2/h3
//! connections with round-robin stream placement (cronet
//! splits by its own policy); quic_congestion_control bbr2 /
//! reno have no quinn equivalent and fall back to cubic
//! (bbr maps to quinn BBR); ECH config is passed through the
//! TLS layer as for other outbounds, cronet ECH query-name
//! behavior is not reproduced.

use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::stream::{base64_encode, random_bytes, sanitize_h2_headers};

#[derive(Clone)]
pub struct NaiveParams {
    pub username: String,
    pub password: String,
    pub insecure_concurrency: i64,
    pub extra_headers: Vec<(String, String)>,
    pub stream_receive_window: Option<u64>,
    pub connection_receive_window: Option<u64>,
    /// Pooled connections stop taking new streams once this
    /// old (cronet ConnectionRotationInterval, resolved by
    /// resolve_connection_rotation_interval: unset/0 is the
    /// Android 10m / other 30m platform default); in-flight
    /// streams keep their connection.
    pub connection_rotation_interval: Option<std::time::Duration>,
    pub udp_over_tcp_version: i64,
}

/// Official default when connection_rotation_interval is
/// unset or non-positive: cronet-go passes only a positive
/// interval as NaivePreamble tunnel_timeout_ms
/// (engine_params_experimental_options.go
/// SetNaivePreambleOptions), and the Chromium side falls
/// back to DefaultTunnelTimeout (naive_preamble_manager.cc:
/// Android 10m, other platforms 30m). An explicit 0 (or a
/// negative duration, which decodes upstream) therefore
/// means the platform default, not "never rotate" — unlike
/// http_client/http/masque rotation, where 0 disables.
pub fn default_connection_rotation_interval() -> std::time::Duration {
    rotation_default(cfg!(target_os = "android"))
}

fn rotation_default(is_android: bool) -> std::time::Duration {
    if is_android {
        std::time::Duration::from_secs(10 * 60)
    } else {
        std::time::Duration::from_secs(30 * 60)
    }
}

/// Resolve the configured interval to the effective one:
/// a positive value wins, anything else (unset, explicit
/// 0, negative-unparseable) is the platform default.
pub fn resolve_connection_rotation_interval(
    configured: Option<std::time::Duration>,
) -> Option<std::time::Duration> {
    resolve_rotation(configured, cfg!(target_os = "android"))
}

fn resolve_rotation(
    configured: Option<std::time::Duration>,
    is_android: bool,
) -> Option<std::time::Duration> {
    Some(
        configured
            .filter(|interval| !interval.is_zero())
            .unwrap_or_else(|| rotation_default(is_android)),
    )
}

/// Whether a pooled connection created at `created` may no
/// longer take new streams at `now`. Injected clock for tests.
pub(crate) fn connection_expired(
    created: std::time::Instant,
    now: std::time::Instant,
    interval: Option<std::time::Duration>,
) -> bool {
    interval.is_some_and(|interval| !interval.is_zero() && now.duration_since(created) >= interval)
}

/// protocol/naive/inbound_conn.go generatePaddingHeader.
pub fn generate_padding_header() -> String {
    const CHARS: &[u8] = b"!#$()+<>?@[]^`{}";
    let padding_len = 30 + (random_bytes(1)[0] as usize % 32);
    let bits = u64::from_le_bytes(random_bytes(8).try_into().unwrap());
    let mut out = String::with_capacity(padding_len);
    for i in 0..16 {
        out.push(CHARS[((bits >> (i * 4)) & 15) as usize] as char);
    }
    for _ in 16..padding_len {
        out.push('~');
    }
    out
}

const PADDING_COUNT: usize = 8;

/// paddingConn write side: first 8 chunks framed.
pub(crate) struct PaddingWriter {
    count: usize,
}

impl PaddingWriter {
    pub(crate) fn new() -> Self {
        Self { count: 0 }
    }
    pub(crate) fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            if self.count < PADDING_COUNT {
                let chunk = &rest[..rest.len().min(65535)];
                let padding_len = random_bytes(1)[0] as usize;
                out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                out.push(padding_len as u8);
                out.extend_from_slice(chunk);
                out.resize(out.len() + padding_len, 0);
                self.count += 1;
                rest = &rest[chunk.len()..];
            } else {
                out.extend_from_slice(rest);
                break;
            }
        }
        out
    }
}

/// paddingConn read side state machine over a byte stream.
#[derive(Default)]
pub(crate) struct PaddingReader {
    count: usize,
    /// Remaining original-data bytes in current frame.
    remaining: usize,
    /// Padding bytes to skip after current frame.
    padding_remaining: usize,
    /// Partial 3-byte frame header.
    header: Vec<u8>,
}

impl PaddingReader {
    /// Feed raw bytes, return decoded stream bytes.
    pub(crate) fn decode(&mut self, mut input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while !input.is_empty() {
            if self.remaining > 0 {
                let n = self.remaining.min(input.len());
                out.extend_from_slice(&input[..n]);
                self.remaining -= n;
                input = &input[n..];
                continue;
            }
            if self.padding_remaining > 0 {
                let n = self.padding_remaining.min(input.len());
                self.padding_remaining -= n;
                input = &input[n..];
                continue;
            }
            if self.count < PADDING_COUNT {
                let need = 3 - self.header.len();
                let n = need.min(input.len());
                self.header.extend_from_slice(&input[..n]);
                input = &input[n..];
                if self.header.len() < 3 {
                    break;
                }
                let original = u16::from_be_bytes([self.header[0], self.header[1]]) as usize;
                self.padding_remaining = self.header[2] as usize;
                self.header.clear();
                self.count += 1;
                self.remaining = original;
                continue;
            }
            out.extend_from_slice(input);
            break;
        }
        out
    }
}

fn authority(target: &Target) -> String {
    if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    }
}

fn connect_headers(
    params: &NaiveParams,
    request: http::request::Builder,
) -> http::request::Builder {
    let mut request = request.header("padding", generate_padding_header());
    if !params.username.is_empty() || !params.password.is_empty() {
        let auth = base64_encode(format!("{}:{}", params.username, params.password).as_bytes());
        request = request.header("proxy-authorization", format!("Basic {auth}"));
    }
    for (name, value) in &sanitize_h2_headers(&params.extra_headers) {
        request = request.header(name.as_str(), value.as_str());
    }
    request
}

/// Bridge h2/h3 body streams with naive padding to a duplex.
fn padding_bridge<F, Fut>(mut send_data: F, recv: tokio::sync::mpsc::Receiver<Vec<u8>>) -> BoxStream
where
    F: FnMut(Vec<u8>, bool) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), CoreError>> + Send,
{
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_read, mut app_write) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        let mut writer = PaddingWriter { count: 0 };
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match app_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let encoded = writer.encode(&buf[..n]);
                    if send_data(encoded, false).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = send_data(Vec::new(), true).await;
    });
    runtime::spawn_scoped(async move {
        let mut reader = PaddingReader::default();
        let mut recv = recv;
        while let Some(data) = recv.recv().await {
            let decoded = reader.decode(&data);
            if !decoded.is_empty() && app_write.write_all(&decoded).await.is_err() {
                return;
            }
        }
        let _ = app_write.shutdown().await;
    });
    Box::pin(app)
}

pub struct NaiveClient {
    params: NaiveParams,
    connections:
        tokio::sync::Mutex<Vec<(h2::client::SendRequest<bytes::Bytes>, std::time::Instant)>>,
    next: AtomicUsize,
}

impl NaiveClient {
    pub fn new(params: NaiveParams) -> Self {
        Self {
            params,
            connections: tokio::sync::Mutex::new(Vec::new()),
            next: AtomicUsize::new(0),
        }
    }

    /// InterfaceUpdated (network switch): drop every
    /// pooled h2 connection — each rides the old network.
    /// Sync and best-effort on the pool lock (held across
    /// an in-flight connect); the engine also orphans
    /// this client on reset (map drain), so a contended
    /// lock cannot make a later dial reuse them.
    /// Dropping the pooled `SendRequest`s closes the
    /// connections once in-flight streams end (close-all
    /// kills those streams on reset).
    pub fn reset_network(&self) {
        if let Ok(mut connections) = self.connections.try_lock() {
            connections.clear();
        }
    }

    fn pool_size(&self) -> usize {
        // cronet insecure_concurrency: 0/1 = single connection.
        (self.params.insecure_concurrency.max(1)) as usize
    }

    pub async fn dial<F, Fut>(
        self: &Arc<Self>,
        target: &Target,
        connect: F,
    ) -> Result<BoxStream, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        let send_request = {
            let mut connections = self.connections.lock().await;
            let now = std::time::Instant::now();
            connections.retain(|(c, created)| {
                !connection_expired(*created, now, self.params.connection_rotation_interval)
                    && c.clone().ready().now_or_never().is_none_or(|r| r.is_ok())
            });
            if connections.len() < self.pool_size() {
                let stream = connect().await?;
                let mut builder = h2::client::Builder::new();
                let (stream_window, connection_window) = common::h2_receive_windows(
                    self.params.stream_receive_window,
                    self.params.connection_receive_window,
                );
                builder.initial_window_size(stream_window);
                builder.initial_connection_window_size(connection_window);
                let (send_request, connection) = builder
                    .handshake(stream)
                    .await
                    .map_err(|e| msg(format!("naive http2 handshake: {e}")))?;
                runtime::spawn_scoped(async move {
                    let _ = connection.await;
                });
                connections.push((send_request, std::time::Instant::now()));
            }
            let index = self.next.fetch_add(1, Ordering::Relaxed) % connections.len();
            connections[index].0.clone()
        };
        self.dial_on(send_request, target).await
    }

    async fn dial_on(
        &self,
        mut send_request: h2::client::SendRequest<bytes::Bytes>,
        target: &Target,
    ) -> Result<BoxStream, CoreError> {
        send_request = send_request
            .ready()
            .await
            .map_err(|e| msg(format!("naive http2: {e}")))?;
        let request = connect_headers(
            &self.params,
            http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(format!("https://{}", authority(target))),
        )
        .body(())
        .map_err(|e| msg(format!("naive request: {e}")))?;
        let (response, send_stream) = send_request
            .send_request(request, false)
            .map_err(|e| msg(format!("naive http2 send request: {e}")))?;
        let response = response
            .await
            .map_err(|e| msg(format!("naive http2 response: {e}")))?;
        if response.status() != http::StatusCode::OK {
            return Err(msg(format!(
                "naive: CONNECT rejected: {}",
                response.status()
            )));
        }
        let mut recv_stream = response.into_body();
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        runtime::spawn_scoped(async move {
            while let Some(result) = recv_stream.data().await {
                match result {
                    Ok(data) => {
                        let _ = recv_stream.flow_control().release_capacity(data.len());
                        if tx.send(data.to_vec()).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        let send_stream = Arc::new(tokio::sync::Mutex::new(send_stream));
        Ok(padding_bridge(
            move |data, end| {
                let send_stream = send_stream.clone();
                async move {
                    let mut send_stream = send_stream.lock().await;
                    let mut rest = &data[..];
                    while !rest.is_empty() {
                        send_stream.reserve_capacity(rest.len());
                        let capacity = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                            .await
                            .ok_or_else(|| msg("naive http2: stream closed"))?
                            .map_err(|e| msg(format!("naive http2 capacity: {e}")))?;
                        if capacity == 0 {
                            continue;
                        }
                        let n = capacity.min(rest.len());
                        send_stream
                            .send_data(bytes::Bytes::copy_from_slice(&rest[..n]), false)
                            .map_err(|e| msg(format!("naive http2 send data: {e}")))?;
                        rest = &rest[n..];
                    }
                    if end {
                        let _ = send_stream.send_data(bytes::Bytes::new(), true);
                    }
                    Ok(())
                }
            },
            rx,
        ))
    }

    /// UDP over TCP (protocol/naive/outbound.go uotClient).
    pub async fn listen_packet<F, Fut>(
        self: &Arc<Self>,
        dst: &UdpAddr,
        connect: F,
    ) -> Result<Arc<dyn adapter::PacketConnection>, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        let magic = crate::outbound::udp::uot_magic_target(self.params.udp_over_tcp_version, "");
        let stream = self.dial(&magic, connect).await?;
        Ok(crate::outbound::udp::uot_packet_conn_version(
            stream,
            dst,
            self.params.udp_over_tcp_version,
        ))
    }
}

fn futures_waker() -> &'static std::task::Waker {
    use std::sync::OnceLock;
    static WAKER: OnceLock<std::task::Waker> = OnceLock::new();
    WAKER.get_or_init(|| std::task::Waker::noop().clone())
}

trait NowOrNever: std::future::Future {
    fn now_or_never(self) -> Option<Self::Output>
    where
        Self: Sized,
    {
        let mut future = std::pin::pin!(self);
        match future
            .as_mut()
            .poll(&mut std::task::Context::from_waker(futures_waker()))
        {
            std::task::Poll::Ready(output) => Some(output),
            std::task::Poll::Pending => None,
        }
    }
}
impl<F: std::future::Future> NowOrNever for F {}

/// HTTP/3 CONNECT for naive quic mode, on an established QUIC
/// connection (protocol/naive/outbound.go QUIC via cronet;
/// inbound HTTP/3 handler is the same ServeHTTP).
pub async fn naive_h3_dial(
    conn: quinn::Connection,
    params: &NaiveParams,
    target: &Target,
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
) -> Result<BoxStream, CoreError> {
    let _ = conn;
    let request = connect_headers(
        params,
        http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("https://{}", authority(target))),
    )
    .body(())
    .map_err(|e| msg(format!("naive request: {e}")))?;
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| msg(format!("naive http3 send request: {e}")))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|e| msg(format!("naive http3 response: {e}")))?;
    if response.status() != http::StatusCode::OK {
        return Err(msg(format!(
            "naive: CONNECT rejected: {}",
            response.status()
        )));
    }
    let (send_half, mut recv_half) = stream.split();
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    runtime::spawn_scoped(async move {
        loop {
            match recv_half.recv_data().await {
                Ok(Some(mut data)) => {
                    use bytes::Buf;
                    let bytes = data.copy_to_bytes(data.remaining());
                    if tx.send(bytes.to_vec()).await.is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
    });
    let send_half = Arc::new(tokio::sync::Mutex::new(send_half));
    Ok(padding_bridge(
        move |data, end| {
            let send_half = send_half.clone();
            async move {
                let mut send_half = send_half.lock().await;
                if !data.is_empty() {
                    send_half
                        .send_data(bytes::Bytes::from(data))
                        .await
                        .map_err(|e| msg(format!("naive http3 send data: {e}")))?;
                }
                if end {
                    let _ = send_half.finish().await;
                }
                Ok(())
            }
        },
        rx,
    ))
}

#[cfg(test)]
mod rotation_tests {
    #[test]
    fn connection_rotation_expiry() {
        let created = std::time::Instant::now();
        let interval = Some(std::time::Duration::from_secs(60));
        assert!(!super::connection_expired(created, created, interval));
        assert!(!super::connection_expired(
            created,
            created + std::time::Duration::from_secs(59),
            interval
        ));
        assert!(super::connection_expired(
            created,
            created + std::time::Duration::from_secs(60),
            interval
        ));
        assert!(!super::connection_expired(
            created,
            created + std::time::Duration::from_secs(3600),
            None
        ));
        assert!(!super::connection_expired(
            created,
            created + std::time::Duration::from_secs(3600),
            Some(std::time::Duration::ZERO)
        ));
    }

    #[test]
    fn connection_rotation_default_platform() {
        use std::time::Duration;
        // Unset / explicit 0: Android 10m, other 30m
        // (naive_preamble_manager.cc DefaultTunnelTimeout).
        for configured in [None, Some(Duration::ZERO)] {
            assert_eq!(
                super::resolve_rotation(configured, true),
                Some(Duration::from_secs(600))
            );
            assert_eq!(
                super::resolve_rotation(configured, false),
                Some(Duration::from_secs(1800))
            );
        }
        // A positive configured value wins on both.
        for is_android in [true, false] {
            assert_eq!(
                super::resolve_rotation(Some(Duration::from_secs(42)), is_android),
                Some(Duration::from_secs(42))
            );
        }
        // The public resolver follows the build platform.
        assert_eq!(
            super::resolve_connection_rotation_interval(None),
            Some(super::default_connection_rotation_interval())
        );
    }
}

#[cfg(test)]
mod send_assert {
    fn assert_send_sync<T: Send + Sync>() {}
    #[test]
    fn client_send_sync() {
        assert_send_sync::<super::NaiveClient>();
        assert_send_sync::<std::sync::Arc<super::NaiveClient>>();
    }
}

#[cfg(test)]
mod padding_reader_tests {
    use super::{PaddingReader, PaddingWriter};

    /// Official 9909dc9 + 83a8418 (Naive inbound padding
    /// forwarded as data / data loss after read timeouts):
    /// the 8th frame's padding must still be stripped, and
    /// arbitrarily split feeds (partial header, partial
    /// padding) must not lose or leak bytes.
    #[test]
    fn padding_stripped_across_splits_including_eighth_frame() {
        let mut writer = PaddingWriter::new();
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        for i in 0..10u8 {
            let chunk = vec![b'a' + i; 100 + i as usize];
            plain.extend_from_slice(&chunk);
            wire.extend_from_slice(&writer.encode(&chunk));
        }
        // Feed one byte at a time: every header/padding
        // boundary is split.
        let mut reader = PaddingReader::default();
        let mut decoded = Vec::new();
        for byte in &wire {
            decoded.extend_from_slice(&reader.decode(&[*byte]));
        }
        assert_eq!(decoded, plain);
        // Whole-buffer feed agrees.
        let mut reader = PaddingReader::default();
        assert_eq!(reader.decode(&wire), plain);
    }
}
