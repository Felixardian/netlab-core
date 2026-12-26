//! CNS inbound (SBR extension; split from `server.rs`,
//! layout batch 3, pure move).

use super::relay::{forward_udp, relay_routed, target_of};
use adapter::DialContext;
use adapter::ReplySink;
use common::msg;
use common::BoxStream;
use common::CoreError;
use common::UdpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
// ---- cns inbound (SBR protocol/cns/inbound.go) ----

#[allow(clippy::too_many_arguments)]
pub async fn handle_cns(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    key: &str,
    password: &str,
    flag: &str,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    // Read request head up to CRLFCRLF, 32KiB cap.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(msg("cns inbound: unexpected EOF"));
        }
        head.push(byte[0]);
        if head.len() > 32 * 1024 {
            return Err(msg("cns inbound: handshake too large"));
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or_default();
    if !request_line.starts_with("CONNECT ") {
        return Err(msg("cns inbound: invalid request"));
    }
    let mut encrypted_target: Option<String> = None;
    let mut udp = false;
    for line in lines {
        if line == flag {
            udp = true;
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case(key) {
                encrypted_target = Some(value.trim().to_string());
            }
        }
    }
    let encrypted_target =
        encrypted_target.ok_or_else(|| msg("cns inbound: missing target header"))?;
    let target_text = crate::outbound::cns::decrypt_host(&encrypted_target, password)
        .ok_or_else(|| msg("cns inbound: invalid target"))?;
    let (host, port) = parse_cns_target(&target_text)?;
    stream
        .write_all(
            b"HTTP/1.1 200 Connection established\r\nServer: CuteBi Network Tunnel, (%>w<%)\r\nConnection: keep-alive\r\n\r\n",
        )
        .await?;
    if udp {
        let packet = crate::outbound::cns::cns_packet(stream, password);
        let (reply_tx, mut reply_rx) =
            tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
        {
            let packet = packet.clone();
            runtime::spawn_scoped(async move {
                use adapter::PacketConnection;
                while let Some((src, data)) = reply_rx.recv().await {
                    if packet.send_to(&data, &src).await.is_err() {
                        break;
                    }
                }
            });
        }
        use adapter::PacketConnection;
        // Per-packet task bound for this connection
        // (unified UDP dispatch gate: per-connection +
        // engine-global caps, counted drops on the gate).
        let gate = Arc::new(runtime::UdpGate::new(runtime::UDP_PER_INBOUND_LIMIT));
        loop {
            let (dst, payload) = packet.recv_from().await?;
            let Some(permit) = runtime::udp_dispatch_permit(&gate) else {
                continue;
            };
            let engine = engine.clone();
            let tag = tag.to_string();
            let reply_tx = reply_tx.clone();
            runtime::spawn_scoped(async move {
                let _permit = permit;
                let _ = forward_udp(
                    &engine,
                    &tag,
                    source,
                    &dst,
                    &payload,
                    udp_timeout,
                    ReplySink::Channel(reply_tx),
                    None,
                )
                .await;
            });
        }
    } else {
        let stream = crate::outbound::cns::cns_wrap(stream, password);
        let target = target_of(tag, host, port, "tcp", Some(source), None);
        relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
    }
}

fn parse_cns_target(text: &str) -> Result<(String, u16), CoreError> {
    let text = text.trim();
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| msg("cns inbound: invalid target"))?;
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| msg("cns inbound: invalid target port"))?
            .unwrap_or(80);
        (host.to_string(), port)
    } else if let Some((host, port)) = text.rsplit_once(':') {
        if host.contains(':') {
            // Bare IPv6 without port.
            (text.to_string(), 80)
        } else {
            (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| msg("cns inbound: invalid target port"))?,
            )
        }
    } else {
        (text.to_string(), 80)
    };
    if host.is_empty() || port == 0 || host.chars().any(|c| c.is_whitespace() || (c as u32) < 0x20)
    {
        return Err(msg("cns inbound: invalid target"));
    }
    Ok((host, port))
}
