//! HTTP inbound h2 CONNECT handling (official:
//! `protocol/http/inbound.go`; split from `server.rs`,
//! layout batch 3, pure move).

mod limit;
use super::naive::naive_h2_request;
use adapter::DialContext;
use common::msg;
use common::BoxStream;
use common::CoreError;
use std::net::SocketAddr;
use std::sync::Arc;
/// HTTP inbound over h2 (CONNECT, no naive padding).
pub async fn handle_http_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
) -> Result<(), CoreError> {
    handle_connect_h2(engine, stream, tag, source, users, false).await
}

/// Options parsed for HTTP/2 share the receive-window/idle fields of
/// HTTP/3. Apply them to the negotiated version only.
pub async fn handle_http_h2_options(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    options: &common::QuicOptions,
) -> Result<(), CoreError> {
    let idle = options
        .idle_timeout
        .as_deref()
        .and_then(common::parse_duration)
        .filter(|d| !d.is_zero())
        .unwrap_or(std::time::Duration::from_secs(60));
    handle_connect_h2_config(engine, stream, tag, source, users, false, idle, options).await
}

pub(crate) async fn handle_connect_h2(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    padding: bool,
) -> Result<(), CoreError> {
    handle_connect_h2_with_idle(
        engine,
        stream,
        tag,
        source,
        users,
        padding,
        common::H2_SERVER_IDLE_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_h2_with_idle(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    padding: bool,
    idle_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    handle_connect_h2_config(
        engine,
        stream,
        tag,
        source,
        users,
        padding,
        idle_timeout,
        &common::QuicOptions::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_h2_config(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::User],
    padding: bool,
    idle_timeout: std::time::Duration,
    options: &common::QuicOptions,
) -> Result<(), CoreError> {
    // Concurrent-stream cap: the bare h2 handshake defaults
    // to unlimited streams, each spawning a dial+relay task
    // (common::H2_SERVER_MAX_CONCURRENT_STREAMS).
    let mut builder = h2::server::Builder::new();
    // transport/http/server.go NewServer: zero selects the HTTP/2
    // default. The library enforces the limit before spawning a handler.
    let cap = u32::try_from(options.max_concurrent_streams)
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or(common::H2_SERVER_MAX_CONCURRENT_STREAMS);
    builder.max_concurrent_streams(cap);
    let stream = if options.max_concurrent_streams > 0 {
        limit::configured_stream(stream)
    } else {
        stream
    };
    if let Some(n) = options.stream_receive_window.filter(|n| *n > 0) {
        builder.initial_window_size(n.min(i32::MAX as u64) as u32);
    }
    if let Some(n) = options.connection_receive_window.filter(|n| *n > 0) {
        builder.initial_connection_window_size(n.min(i32::MAX as u64) as u32);
    }
    // x/net/http2: an accepted stream that never sends the preface
    // must not hold an accept permit indefinitely.
    let mut connection = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        builder.handshake(stream),
    )
    .await
    .map_err(|_| msg("h2: preface timeout"))?
    .map_err(|e| msg(format!("naive h2 handshake: {e}")))?;
    // Idle close: no active CONNECT streams and no new
    // stream for the timeout ends the connection
    // (common::H2_SERVER_IDLE_TIMEOUT).
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut idle_since = std::time::Instant::now();
    let tick = (idle_timeout / 4).clamp(
        std::time::Duration::from_millis(10),
        std::time::Duration::from_secs(30),
    );
    loop {
        let request = match tokio::time::timeout(tick, connection.accept()).await {
            Err(_) => {
                if active.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                    idle_since = std::time::Instant::now();
                } else if idle_since.elapsed() >= idle_timeout {
                    connection.graceful_shutdown();
                    // Flush GOAWAY and retain the one-second close grace.
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(1),
                        connection.accept(),
                    )
                    .await;
                    return Ok(());
                }
                continue;
            }
            Ok(None) => break,
            Ok(Some(request)) => request,
        };
        idle_since = std::time::Instant::now();
        let (request, mut respond) = request.map_err(|e| msg(format!("naive h2 accept: {e}")))?;
        let engine = engine.clone();
        let tag = tag.to_string();
        let users = users.to_vec();
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active = active.clone();
        runtime::spawn_scoped(async move {
            let _ = naive_h2_request(engine, request, &mut respond, &tag, source, &users, padding)
                .await;
            active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
    Ok(())
}

#[cfg(test)]
mod h2_inbound_tests {
    use super::*;

    struct NullEngine;

    impl DialContext for NullEngine {
        fn resolve_domain<'a>(
            &'a self,
            _host: &'a str,
            _server: Option<&'a str>,
            _strategy: Option<&'a str>,
            _inbound: &'a str,
            _tcp: bool,
        ) -> adapter::BoxFuture<'a, Result<Vec<std::net::IpAddr>, CoreError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn dial<'a>(
            &'a self,
            _target: &'a common::Target,
        ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
            Box::pin(async { Err(msg("null engine")) })
        }
        fn route(&self, _target: &common::Target) -> Result<adapter::RouteDecision, CoreError> {
            Err(msg("null engine"))
        }
        fn resolve_group_network(
            &self,
            _tag: &str,
            _depth: usize,
            _network: &str,
        ) -> Result<String, CoreError> {
            Err(msg("null engine"))
        }
        fn listen_packet_leaf<'a>(
            &'a self,
            _tag: &'a str,
            _dst: &'a common::UdpAddr,
            _inbound: &'a str,
            _depth: usize,
        ) -> adapter::BoxFuture<'a, Result<adapter::PacketConn, CoreError>> {
            Box::pin(async { Err(msg("null engine")) })
        }
        fn udp_forward<'a>(
            &'a self,
            _inbound: &'a str,
            _src: (std::net::IpAddr, u16),
            _dst: &'a common::UdpAddr,
            _payload: &'a [u8],
            _timeout: std::time::Duration,
            _mapping: adapter::NatBehavior,
            _filtering: adapter::NatBehavior,
            _nat_max: u32,
            _reply: adapter::ReplySink,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("null engine")) })
        }
        fn dns_exchange_raw<'a>(
            &'a self,
            _query: &'a [u8],
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<Vec<u8>, CoreError>> {
            Box::pin(async { Err(msg("null engine")) })
        }
        fn handle_hijack_dns<'a>(
            &'a self,
            _stream: BoxStream,
            _inbound: &'a str,
        ) -> adapter::BoxFuture<'a, Result<(), CoreError>> {
            Box::pin(async { Err(msg("null engine")) })
        }
    }

    /// An idle inbound h2 connection (no CONNECT streams)
    /// is closed by the server after the idle timeout
    /// instead of lingering until the peer goes away.
    #[tokio::test]
    async fn idle_h2_connection_closed_by_server() {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let server = runtime::spawn_scoped(handle_connect_h2_with_idle(
            Arc::new(NullEngine),
            Box::pin(server_side),
            "in",
            "127.0.0.1:1234".parse().unwrap(),
            &[],
            false,
            std::time::Duration::from_millis(150),
        ));
        let (_send_request, connection) = h2::client::handshake(client_side).await.unwrap();
        // The client connection driver ends when the server
        // closes the idle connection.
        tokio::time::timeout(std::time::Duration::from_secs(3), connection)
            .await
            .expect("server must close the idle h2 connection")
            .ok();
        tokio::time::timeout(std::time::Duration::from_secs(3), server)
            .await
            .expect("server task must end")
            .unwrap()
            .unwrap();
    }
}
