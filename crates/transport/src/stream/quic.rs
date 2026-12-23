//! Split from `stream.rs` (layout batch 5, pure move).

// Explicit imports (not `super::*`): the glob would bring the
// `quic` submodule name into scope and shadow the extern `quic`
// crate used below as `quic::quic::...`.
use super::{msg, Arc, BoxStream, CoreError, TlsOptions};
use tokio::io::AsyncWriteExt;

/// transport/v2rayquic client: QUIC connection (ALPN h3 default),
/// one bidirectional stream per dial. Called by the engine with a
/// resolved server address since QUIC needs UDP, not the TCP
/// stream. Pooling deviation: fresh connection per dial.
pub async fn quic_transport_dial(
    addr: std::net::SocketAddr,
    tls: Option<&TlsOptions>,
    server: &str,
    packet: Option<adapter::PacketConn>,
) -> Result<BoxStream, CoreError> {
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
    if !cfg!(any(target_os = "linux", target_os = "windows")) {
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.mtu_discovery_config(None);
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
    let (send, recv) = connection
        .open_bi()
        .await
        .map_err(|e| msg(format!("quic transport open stream: {e}")))?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let mut send = send;
    let mut recv = recv;
    runtime::spawn_scoped(async move {
        let _ = tokio::io::copy(&mut app_rd, &mut send).await;
        let _ = send.finish();
        // Keep endpoint/connection alive until upload ends.
        drop(connection);
        drop(endpoint);
    });
    runtime::spawn_scoped(async move {
        let _ = tokio::io::copy(&mut recv, &mut app_wr).await;
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}
