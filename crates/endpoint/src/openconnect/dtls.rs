//! Split from `openconnect.rs` (layout batch 4, pure move).

use super::*;

pub(super) struct DtlsChannel {
    pub(super) transport: Box<dyn crate::dtls::DtlsTransport>,
    pub(super) session: crate::dtls::DtlsSession,
}

pub(super) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// DTLS-PSK establishment from CONNECT response headers
/// (draft-mavrogiannopoulos-openconnect §DTLS). `Ok(None)`
/// when the server did not offer PSK-NEGOTIATE.
pub(super) async fn establish_dtls(
    engine: &Arc<dyn DialContext>,
    options: &OpenConnectOptions,
    tag: &str,
    server_host: &str,
    response: &HttpResponse,
    dtls_psk: Option<&[u8]>,
) -> Result<Option<DtlsChannel>, CoreError> {
    let Some(psk) = dtls_psk else {
        return Ok(None);
    };
    let offered = response
        .header("x-dtls-ciphersuite")
        .is_some_and(|value| value.contains("PSK-NEGOTIATE"));
    let (Some(app_id), Some(port)) = (
        response.header("x-dtls-app-id").and_then(hex_decode),
        response
            .header("x-dtls-port")
            .and_then(|value| value.parse::<u16>().ok()),
    ) else {
        return Ok(None);
    };
    if !offered {
        return Ok(None);
    }
    let resolver = options.common.domain_resolver.as_ref();
    let ips = engine
        .resolve_domain(
            server_host,
            resolver.and_then(|r| r.server_tag()),
            resolver.and_then(|r| r.strategy.as_deref()),
            tag,
            false,
        )
        .await?;
    let server_ip = ips
        .first()
        .copied()
        .ok_or_else(|| msg("openconnect: DTLS server did not resolve"))?;
    let peer = std::net::SocketAddr::new(server_ip, port);
    let transport: Box<dyn crate::dtls::DtlsTransport> =
        if let Some(detour) = &options.common.detour {
            let leaf = engine.resolve_group_network(detour, 0, "udp")?;
            let conn = Box::pin(engine.listen_packet_leaf(
                &leaf,
                &common::UdpAddr::new(server_host.to_string(), port),
                tag,
                0,
            ))
            .await?;
            Box::new(crate::dtls::PacketPeer {
                conn,
                peer: common::UdpAddr::new(server_ip.to_string(), port),
            })
        } else {
            let bind: std::net::SocketAddr = if server_ip.is_ipv6() {
                format!("[::]:{}", options.dtls_local_port).parse().unwrap()
            } else {
                format!("0.0.0.0:{}", options.dtls_local_port)
                    .parse()
                    .unwrap()
            };
            let socket = net::bind_udp(bind)
                .await
                .map_err(|e| msg(format!("openconnect DTLS bind: {e}")))?;
            Box::new(crate::dtls::UdpPeer {
                socket: Arc::new(socket),
                peer,
            })
        };
    let identity = if options.username.is_empty() {
        "openconnect"
    } else {
        &options.username
    };
    let session = crate::dtls::client_handshake(
        transport.as_ref(),
        psk,
        &app_id,
        identity,
        Duration::from_secs(6),
    )
    .await?;
    Ok(Some(DtlsChannel { transport, session }))
}
