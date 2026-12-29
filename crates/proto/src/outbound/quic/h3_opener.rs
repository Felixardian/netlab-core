//! Split from `quic.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- HTTP/3 opener for the HTTP outbound (transport/http/client_h3.go) ----

pub struct Http3Params<'a> {
    pub detour: Option<&'a str>,
    pub server: &'a str,
    pub server_port: u16,
    pub tls: &'a TlsOptions,
    pub quic: &'a QuicOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
    pub congestion: &'a str,
    /// option/http.go ConnectionRotationInterval
    /// (transport/http client_h3.go rotateAt): the cached
    /// HTTP/3 connection stops taking new streams once
    /// this old.
    pub connection_rotation_interval: Option<std::time::Duration>,
}

pub enum Http3OpenError {
    /// QUIC/HTTP3 unavailable: caller marks broken + backoff,
    /// then version fallback (client_h3.go).
    Unavailable(CoreError),
    ExtendedConnectUnsupported,
    Other(CoreError),
}

/// Open one HTTP/3 CONNECT (plain, or extended connect-udp
/// when `extended_connect`) on the per-outbound cached QUIC
/// connection. ALPN defaults to h3, early data on (official
/// DialEarly). CONNECT-UDP rides capsules on the request
/// stream; the h3 crate has no datagram API (deviation, see
/// protocol.rs HttpClient).
pub async fn http3_open(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &Http3Params<'_>,
    inbound: &str,
    mut request: http::Request<()>,
    extended_connect: bool,
    fast_open: bool,
) -> Result<BoxStream, Http3OpenError> {
    let mut guard = cache.established.lock().await;
    if guard.as_ref().is_none_or(|e| {
        e.conn.close_reason().is_some()
            || crate::outbound::naive::connection_expired(
                e.created_at,
                std::time::Instant::now(),
                params.connection_rotation_interval,
            )
    }) {
        // Rotated-out connection: dropping the cache entry
        // stops new streams; in-flight streams drain.
        *guard = None;
        let dial = DialParams {
            server: params.server,
            server_port: params.server_port,
            domain_resolver: params.domain_resolver,
            tls: params.tls,
            quic: params.quic,
            salamander_password: None,
            xplus_password: None,
            server_ports: &[],
            hop_interval: None,
            hop_interval_max: None,
            gecko: None,
            default_alpn: Some("h3"),
            congestion: params.congestion,
            brutal_bps: 0,
            detour: params.detour,
            hy2_defaults: false,
            early_data: true,
            brutal_debug: false,
            logger: None,
            log_tag: String::new(),
        };
        let (endpoint, conn, _accepted) = connect(engine, cache, &dial, inbound, false)
            .await
            .map_err(Http3OpenError::Unavailable)?;
        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true);
        builder.enable_datagram(true);
        let (mut driver, send_request) = builder
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| Http3OpenError::Unavailable(msg(format!("http3: {e}"))))?;
        runtime::spawn_scoped(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        *guard = Some(Established {
            _endpoint: endpoint,
            conn,
            _h3_send: Some(send_request),
            created_at: std::time::Instant::now(),
        });
    }
    let established = guard.as_mut().unwrap();
    let send_request = established._h3_send.as_mut().unwrap();
    if extended_connect {
        // Wait for peer SETTINGS: Cow::Borrowed means they
        // arrived, Cow::Owned is the pre-SETTINGS default.
        use h3::ConnectionState as _;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let settings = send_request.settings();
            if matches!(settings, std::borrow::Cow::Borrowed(_)) {
                if !settings.enable_extended_connect() {
                    return Err(Http3OpenError::ExtendedConnectUnsupported);
                }
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(Http3OpenError::Unavailable(msg(
                    "http3: peer SETTINGS timeout",
                )));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        request
            .extensions_mut()
            .insert(h3::ext::Protocol::CONNECT_UDP);
    }
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| Http3OpenError::Unavailable(msg(format!("http3 send request: {e}"))))?;
    if fast_open {
        // client_h3.go fast open: HEADERS sent, return now;
        // capsule writes flow immediately, response status is
        // verified in the background (handshake timeout) and a
        // rejection surfaces on the first read.
        let (mut send_half, mut recv_half) = stream.split();
        let (app, peer) = tokio::io::duplex(64 * 1024);
        let (app_read, app_write) = tokio::io::split(Box::pin(app) as BoxStream);
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        runtime::spawn_scoped(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                use tokio::io::AsyncReadExt as _;
                match peer_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if send_half
                            .send_data(bytes::Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
            let _ = send_half.finish().await;
        });
        let handshake = async move {
            let response = tokio::time::timeout(Duration::from_secs(15), recv_half.recv_response())
                .await
                .map_err(|_| msg("http3 response: timeout"))?
                .map_err(|e| msg(format!("http3 response: {e}")))?;
            if response.status() != http::StatusCode::OK {
                return Err(crate::outbound::protocol::http_status_error(
                    response.status(),
                ));
            }
            runtime::spawn_scoped(async move {
                use tokio::io::AsyncWriteExt as _;
                while let Ok(Some(mut data)) = recv_half.recv_data().await {
                    use bytes::Buf as _;
                    let chunk = data.copy_to_bytes(data.remaining());
                    if peer_write.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                let _ = peer_write.shutdown().await;
            });
            Ok((app_read, Vec::new()))
        };
        return Ok(crate::outbound::protocol::fast_open_stream(
            app_write, handshake,
        ));
    }
    let response = stream
        .recv_response()
        .await
        .map_err(|e| Http3OpenError::Unavailable(msg(format!("http3 response: {e}"))))?;
    if response.status() != http::StatusCode::OK {
        return Err(Http3OpenError::Other(
            crate::outbound::protocol::http_status_error(response.status()),
        ));
    }
    let (mut send_half, mut recv_half) = stream.split();
    let (app, peer) = tokio::io::duplex(64 * 1024);
    let (mut peer_read, mut peer_write) = tokio::io::split(peer);
    runtime::spawn_scoped(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            use tokio::io::AsyncReadExt as _;
            match peer_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send_half
                        .send_data(bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = send_half.finish().await;
    });
    runtime::spawn_scoped(async move {
        use tokio::io::AsyncWriteExt as _;
        while let Ok(Some(mut data)) = recv_half.recv_data().await {
            use bytes::Buf as _;
            let chunk = data.copy_to_bytes(data.remaining());
            if peer_write.write_all(&chunk).await.is_err() {
                return;
            }
        }
        let _ = peer_write.shutdown().await;
    });
    Ok(Box::pin(app))
}
