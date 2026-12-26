//! Trojan inbound (official: `protocol/trojan/inbound.go`;
//! split from `server.rs`, layout batch 3, pure move).

use super::relay::{forward_udp, read_exact_vec, read_socksaddr, relay_routed, target_of};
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
// ---- trojan inbound (transport/trojan server) ----

pub async fn handle_trojan(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    users: &[common::NamedUser],
    fallback: Option<(String, u16)>,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    // Read key(56 hex) + CRLF; on mismatch, fallback (official:
    // unauthenticated traffic goes to the fallback server).
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < 58 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let key = String::from_utf8_lossy(&head).into_owned();
    let user = users.iter().find(|u| {
        head.len() == 58
            && &head[56..58] == b"\r\n"
            && crate::outbound::protocol::trojan_key_hex(&u.password) == key[..56]
    });
    let Some(user) = user else {
        if let Some((server, port)) = fallback {
            let mut upstream = net::connect_tcp(
                tokio::net::lookup_host((server.as_str(), port))
                    .await?
                    .next()
                    .ok_or_else(|| msg("trojan fallback: no address"))?,
            )
            .await?;
            upstream.write_all(&head).await?;
            let mut stream = stream;
            let mut upstream: BoxStream = Box::pin(upstream);
            common::relay_bidirectional(&mut stream, &mut upstream).await?;
            return Ok(());
        }
        return Err(msg("trojan: authentication failed"));
    };
    let auth_user = (!user.name.is_empty()).then(|| user.name.clone());
    let command = read_exact_vec(&mut stream, 1).await?[0];
    let dst = read_socksaddr(&mut stream).await?;
    let crlf = read_exact_vec(&mut stream, 2).await?;
    if &crlf != b"\r\n" {
        return Err(msg("trojan: bad request terminator"));
    }
    match command {
        0x01 => {
            let target = target_of(tag, dst.host, dst.port, "tcp", Some(source), auth_user);
            relay_routed(engine, stream, target, Vec::new(), |s| async move { Ok(s) }).await
        }
        0x03 => {
            // CommandUDP: socksaddr + len + CRLF + payload frames.
            let (rd, mut wr) = tokio::io::split(stream);
            let (reply_tx, mut reply_rx) =
                tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(adapter::UDP_REPLY_QUEUE_CAPACITY);
            runtime::spawn_scoped(async move {
                while let Some((src, data)) = reply_rx.recv().await {
                    let mut frame = common::socksaddr(&src.host, src.port);
                    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(&data);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
            });
            // ReadHalf is not a BoxStream; bridge it through a
            // duplex so the generic loop can read socksaddrs.
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
            let mut rd = rd;
            runtime::spawn_scoped(async move {
                let _ = tokio::io::copy(&mut rd, &mut app_wr).await;
                let _ = app_wr.shutdown().await;
            });
            runtime::spawn_scoped(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match app_rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
            trojan_udp_loop(
                engine,
                Box::pin(app),
                tag,
                source,
                udp_timeout,
                reply_tx,
                auth_user,
            )
            .await
        }
        other => Err(msg(format!("trojan: unknown command {other}"))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn trojan_udp_loop(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    source: SocketAddr,
    timeout: std::time::Duration,
    reply_tx: tokio::sync::mpsc::Sender<(UdpAddr, Vec<u8>)>,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    loop {
        // transport/trojan/protocol.go ClientHandshakePacket writes
        // the request address and then a complete WritePacket frame,
        // including its own address, even for the very first packet.
        let dst = read_socksaddr(&mut stream).await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(msg("trojan: bad udp frame terminator"));
        }
        let data_len = u16::from_be_bytes(len) as usize;
        let mut data = vec![0u8; data_len];
        stream.read_exact(&mut data).await?;
        if let Err(error) = forward_udp(
            &engine,
            tag,
            source,
            &dst,
            &data,
            timeout,
            ReplySink::Channel(reply_tx.clone()),
            auth_user.as_deref(),
        )
        .await
        {
            adapter::record_stream_udp_packet_failed();
            engine.log(
                common::LogLevel::Warn,
                format!("trojan udp packet forward failed in {tag}: {error}"),
            );
        }
    }
}
