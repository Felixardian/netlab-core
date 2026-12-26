//! Split from `stream.rs` (layout batch 5, pure move).

// Explicit imports (not `super::*`): the glob would bring the
// `quic` submodule name into scope and shadow the extern `quic`
// crate used below as `quic::quic::...`.
use super::{msg, Arc, BoxStream, CoreError, TlsOptions};
use tokio::io::AsyncWriteExt;

/// transport/v2rayquic client: QUIC connection (ALPN h3 default),
/// one bidirectional stream per dial. Called by the engine with a
/// resolved server address since QUIC needs UDP, not the TCP
/// stream. The engine pools the connection (single-flight
/// establishment, one stream per dial) like official
/// v2rayquic; this wrapper dials + opens in one step.
pub async fn quic_transport_dial(
    addr: std::net::SocketAddr,
    tls: Option<&TlsOptions>,
    server: &str,
    packet: Option<adapter::PacketConn>,
) -> Result<BoxStream, CoreError> {
    let (endpoint, connection) = quic_dial_connection(addr, tls, server, packet).await?;
    let stream = open_quic_stream(&connection).await.map_err(|e| e.error)?;
    // Keep the endpoint alive for the connection's lifetime
    // (the pooled path keeps it in the pool instead).
    let closed = connection.clone();
    runtime::spawn_scoped(async move {
        closed.closed().await;
        drop(endpoint);
    });
    Ok(stream)
}

/// Establish the pooled QUIC connection (endpoint + connection
/// handles are cheap clones kept by the pool).
pub async fn quic_dial_connection(
    addr: std::net::SocketAddr,
    tls: Option<&TlsOptions>,
    server: &str,
    packet: Option<adapter::PacketConn>,
) -> Result<(quinn::Endpoint, quinn::Connection), CoreError> {
    let mut tls = tls.cloned().unwrap_or_default();
    tls.enabled = true;
    if tls.alpn.is_empty() {
        tls.alpn = vec!["h3".to_string()];
    }
    let config = tls::tls::tls_client_config(&tls, server, Some(&[&rustls::version::TLS13]))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(config)
            .map_err(|e| msg(format!("quic transport tls: {e}")))?,
    ));
    // C-QUIC-3: official v2rayquic sets
    // DisablePathMTUDiscovery = !IsLinux && !IsWindows
    // (client.go/server.go); quinn enables MTU discovery
    // by default on every platform.
    {
        let mut transport_config = quinn::TransportConfig::default();
        quic::apply_bounded_windows(&mut transport_config);
        transport_config.max_concurrent_bidi_streams(
            quinn::VarInt::from_u64(quic::DEFAULT_MAX_CONCURRENT_STREAMS).unwrap(),
        );
        transport_config.max_concurrent_uni_streams(
            quinn::VarInt::from_u64(quic::DEFAULT_MAX_CONCURRENT_STREAMS).unwrap(),
        );
        if !cfg!(any(target_os = "linux", target_os = "windows")) {
            transport_config.mtu_discovery_config(None);
        }
        client_config.transport_config(Arc::new(transport_config));
    }
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let mut endpoint = match packet {
        Some(packet) => {
            let runtime =
                quinn::default_runtime().ok_or_else(|| msg("quic transport: no runtime"))?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                std::sync::Arc::new(quic::quic::PacketConnSocket::new(packet, bind)),
                runtime,
            )
            .map_err(|e| msg(format!("quic transport: {e}")))?
        }
        None => {
            // Endpoint::client would create its own unprotected
            // UDP socket (loops into TUN); supply a factory socket.
            let runtime =
                quinn::default_runtime().ok_or_else(|| msg("quic transport: no runtime"))?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                std::sync::Arc::new(quic::quic::UdpSocketWrapper::new(std::sync::Arc::new(
                    net::bind_udp(bind).await?,
                ))),
                runtime,
            )
            .map_err(|e| msg(format!("quic transport: {e}")))?
        }
    };
    endpoint.set_default_client_config(client_config);
    let server_name = tls
        .server_name
        .clone()
        .unwrap_or_else(|| server.to_string());
    // C-QUIC-3: bound the QUIC handshake by the TLS
    // handshake timeout (official default TCPTimeout);
    // quinn has no handshake deadline by default, so a
    // silent peer hung the dial forever.
    let handshake_timeout = common::resolve_tls_handshake_timeout(Some(&tls.handshake_timeout))
        .unwrap_or(std::time::Duration::from_secs(15));
    let connection = tokio::time::timeout(
        handshake_timeout,
        endpoint
            .connect(addr, &server_name)
            .map_err(|e| msg(format!("quic transport: {e}")))?,
    )
    .await
    .map_err(|_| msg("quic transport: handshake timeout"))?
    .map_err(|e| msg(format!("quic transport connect: {e}")))?;
    Ok((endpoint, connection))
}

/// Open one bidirectional stream on a (possibly pooled) QUIC
/// connection. Failure marks the session dead so the caller
/// invalidates it and redials once.
pub async fn open_quic_stream(
    connection: &quinn::Connection,
) -> Result<BoxStream, super::pool::OpenError> {
    let (send, recv) = connection.open_bi().await.map_err(|e| {
        super::pool::OpenError::dead(msg(format!("quic transport open stream: {e}")))
    })?;
    let connection = connection.clone();
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let mut send = send;
    let mut recv = recv;
    runtime::spawn_scoped(async move {
        let _ = tokio::io::copy(&mut app_rd, &mut send).await;
        let _ = send.finish();
        // Keep the connection alive until upload ends (the
        // pool owns the endpoint).
        drop(connection);
    });
    runtime::spawn_scoped(async move {
        let _ = tokio::io::copy(&mut recv, &mut app_wr).await;
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}
