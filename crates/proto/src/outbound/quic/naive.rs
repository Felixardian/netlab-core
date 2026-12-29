//! Split from `quic.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

/// Naive QUIC mode connection (h3 CONNECT streams on one QUIC
/// connection, cached per outbound).
pub struct NaiveQuicParams<'a> {
    pub detour: Option<&'a str>,
    pub server: &'a str,
    pub server_port: u16,
    pub congestion_control: &'a str,
    pub stream_receive_window: Option<u64>,
    /// Effective connection window: connection_receive_window,
    /// or the deprecated quic_session_receive_window when the
    /// former is unset (protocol/naive/outbound.go).
    pub connection_receive_window: Option<u64>,
    pub connection_rotation_interval: Option<std::time::Duration>,
    pub tls: &'a TlsOptions,
    pub domain_resolver: Option<&'a DomainResolver>,
}

pub async fn naive_quic_dial(
    engine: &Arc<dyn DialContext>,
    cache: &Arc<QuicCache>,
    params: &NaiveQuicParams<'_>,
    naive: &crate::outbound::naive::NaiveParams,
    target: &Target,
) -> Result<BoxStream, CoreError> {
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
        // stops new streams; in-flight streams hold their
        // own h3 halves and drain on the old connection.
        *guard = None;
        let quic_options = QuicOptions {
            stream_receive_window: params.stream_receive_window,
            connection_receive_window: params.connection_receive_window,
            ..Default::default()
        };
        let dial = DialParams {
            server: params.server,
            server_port: params.server_port,
            domain_resolver: params.domain_resolver,
            tls: params.tls,
            quic: &quic_options,
            salamander_password: None,
            xplus_password: None,
            server_ports: &[],
            hop_interval: None,
            hop_interval_max: None,
            gecko: None,
            default_alpn: Some("h3"),
            congestion: params.congestion_control,
            brutal_bps: 0,
            detour: params.detour,
            hy2_defaults: false,
            early_data: false,
            brutal_debug: false,
            logger: None,
            log_tag: String::new(),
        };
        let (endpoint, conn, _accepted) =
            connect(engine, cache, &dial, &target.inbound, true).await?;
        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| msg(format!("naive http3: {e}")))?;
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
    let conn = established.conn.clone();
    let send_request = established._h3_send.as_mut().unwrap();
    crate::outbound::naive::naive_h3_dial(conn, naive, target, send_request).await
}
