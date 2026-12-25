//! DERP relay client (tailscale `derp` protocol, client
//! side): HTTP upgrade to `/derp`, ServerKey / ClientInfo /
//! ServerInfo handshake with naclbox-sealed JSON, then
//! SendPacket/RecvPacket frames with KeepAlive, Ping/Pong,
//! PeerGone/PeerPresent and NotePreferred. One connection to
//! one node of the region at a time; failures reconnect with
//! backoff, rotating nodes. Own implementation from the
//! protocol description; the server side lives in
//! `crates/service` (`service/derp`).

use super::{nacl_box_open, nacl_box_seal, random_bytes, DerpNode};
use adapter::DialContext;
use common::{msg, BoxStream, CoreError, LogLevel, Target};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// derp.Magic "DERP🔑".
const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
const DERP_PROTOCOL_VERSION: u64 = 2;

#[allow(dead_code)]
mod frame {
    pub const SERVER_KEY: u8 = 0x01;
    pub const CLIENT_INFO: u8 = 0x02;
    pub const SERVER_INFO: u8 = 0x03;
    pub const SEND_PACKET: u8 = 0x04;
    pub const RECV_PACKET: u8 = 0x05;
    pub const KEEP_ALIVE: u8 = 0x06;
    pub const NOTE_PREFERRED: u8 = 0x07;
    pub const PEER_GONE: u8 = 0x08;
    pub const PEER_PRESENT: u8 = 0x09;
    pub const PING: u8 = 0x12;
    pub const PONG: u8 = 0x13;
    pub const HEALTH: u8 = 0x14;
    pub const RESTARTING: u8 = 0x15;
}

fn encode_frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(frame_type);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub enum DerpEvent {
    Connected,
    Disconnected,
    Packet {
        src: [u8; 32],
        packet: Vec<u8>,
    },
    PeerGone {
        #[allow(dead_code)]
        key: [u8; 32],
    },
    PeerPresent {
        #[allow(dead_code)]
        key: [u8; 32],
    },
}

enum DerpCmd {
    Send { dest: [u8; 32], packet: Vec<u8> },
    NotePreferred(bool),
}

/// Handle to the DERP connection task. Dropping every clone
/// ends the task (command channel closes).
#[derive(Clone)]
pub struct DerpClient {
    cmd_tx: mpsc::Sender<DerpCmd>,
}

impl DerpClient {
    pub fn send_packet(&self, dest: [u8; 32], packet: Vec<u8>) {
        let _ = self.cmd_tx.try_send(DerpCmd::Send { dest, packet });
    }
    pub fn note_preferred(&self, preferred: bool) {
        let _ = self.cmd_tx.try_send(DerpCmd::NotePreferred(preferred));
    }
}

pub struct DerpClientConfig {
    pub engine: Arc<dyn DialContext>,
    pub log_tag: String,
    pub inbound_tag: String,
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub nodes: Vec<DerpNode>,
    pub detour: Option<String>,
    pub domain_resolver: Option<common::DomainResolver>,
}

/// Spawn the reconnecting DERP client; events arrive on the
/// returned receiver.
pub fn start_derp_client(config: DerpClientConfig) -> (DerpClient, mpsc::Receiver<DerpEvent>) {
    let (cmd_tx, cmd_rx) = mpsc::channel::<DerpCmd>(256);
    let (event_tx, event_rx) = mpsc::channel::<DerpEvent>(256);
    runtime::spawn_scoped(run_derp_client(config, cmd_rx, event_tx));
    (DerpClient { cmd_tx }, event_rx)
}

async fn run_derp_client(
    config: DerpClientConfig,
    mut cmd_rx: mpsc::Receiver<DerpCmd>,
    event_tx: mpsc::Sender<DerpEvent>,
) {
    let mut node_index = 0usize;
    let mut backoff = Duration::from_secs(1);
    loop {
        if config.nodes.is_empty() {
            return;
        }
        let node = &config.nodes[node_index % config.nodes.len()];
        match connect_derp(&config, node).await {
            Ok(stream) => {
                backoff = Duration::from_secs(1);
                let _ = event_tx.send(DerpEvent::Connected).await;
                let closed = serve_derp(stream, &mut cmd_rx, &event_tx).await;
                let _ = event_tx.send(DerpEvent::Disconnected).await;
                if closed {
                    return;
                }
            }
            Err(error) => {
                config.engine.log_tagged(
                    LogLevel::Debug,
                    &config.log_tag,
                    format!("derp connect {}:{}: {error}", node.host, node.port),
                );
            }
        }
        node_index = node_index.wrapping_add(1);
        // Backoff, but wake immediately if the owner goes away.
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            cmd = cmd_rx.recv() => {
                if cmd.is_none() {
                    return;
                }
                // Queued sends during an outage are dropped
                // (DERP itself is lossy; meow/WireGuard retry).
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn connect_derp(config: &DerpClientConfig, node: &DerpNode) -> Result<BoxStream, CoreError> {
    // Resolve through the configured domain resolver when
    // dialing directly (detour dials carry the domain).
    let host = if config.detour.is_none() {
        match node.host.parse::<std::net::IpAddr>() {
            Ok(_) => node.host.clone(),
            Err(_) => {
                let resolver = config.domain_resolver.as_ref();
                let ips = config
                    .engine
                    .resolve_domain(
                        &node.host,
                        resolver.and_then(|r| r.server_tag()),
                        resolver.and_then(|r| r.strategy.as_deref()),
                        &config.inbound_tag,
                        true,
                    )
                    .await?;
                ips.first()
                    .map(|ip| ip.to_string())
                    .ok_or_else(|| msg(format!("derp: resolve {}: no addresses", node.host)))?
            }
        }
    } else {
        node.host.clone()
    };
    let target = Target {
        host,
        port: node.port,
        network: "tcp".into(),
        inbound: config.inbound_tag.clone(),
        meta: Default::default(),
    };
    let mut stream = tokio::time::timeout(
        Duration::from_secs(15),
        config.engine.dial_detour(config.detour.as_deref(), &target),
    )
    .await
    .map_err(|_| msg(format!("derp dial {}:{}: timeout", node.host, node.port)))??;
    if node.tls_enabled() {
        let mut tls = node.tls.clone().unwrap_or_default();
        tls.enabled = true;
        if tls.alpn.is_empty() {
            tls.alpn = vec!["http/1.1".into()];
        }
        let server_name = node
            .cert_name
            .clone()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| node.host.clone());
        stream = tls::tls::tls_wrap(stream, &tls, &server_name).await?;
    }
    // HTTP upgrade (derp client DialRegionTLS / DialRegion).
    let host_header = if node.host.contains(':') && !node.host.starts_with('[') {
        format!("[{}]:{}", node.host, node.port)
    } else {
        format!("{}:{}", node.host, node.port)
    };
    let request = format!(
        "GET /derp HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Fast-Start: 1\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    // Fast-start servers skip the 101 and speak DERP frames
    // immediately; others answer 101 first. Peek one byte:
    // 'H' starts an HTTP response, anything else is a frame
    // type (ServerKey = 0x01).
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(15), stream.read_exact(&mut first))
        .await
        .map_err(|_| msg("derp handshake: timeout"))??;
    let mut buffered: Vec<u8> = Vec::new();
    if first[0] == b'H' {
        let mut head = vec![b'H'];
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await?;
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            if head.len() > 64 * 1024 {
                return Err(msg("derp handshake: oversized HTTP response"));
            }
        }
        let head_text = String::from_utf8_lossy(&head);
        if !head_text.starts_with("HTTP/1.1 101") && !head_text.starts_with("HTTP/1.0 101") {
            let status = head_text.lines().next().unwrap_or_default().to_string();
            return Err(msg(format!("derp upgrade rejected: {status}")));
        }
    } else {
        buffered.push(first[0]);
    }
    // FrameServerKey: magic + server public key.
    let (frame_type, payload) = read_frame(&mut stream, &mut buffered)
        .await
        .ok_or_else(|| msg("derp handshake: closed before ServerKey"))?;
    if frame_type != frame::SERVER_KEY
        || payload.len() < DERP_MAGIC.len() + 32
        || payload[..DERP_MAGIC.len()] != DERP_MAGIC
    {
        return Err(msg("derp handshake: invalid ServerKey frame"));
    }
    let server_public: [u8; 32] = payload[DERP_MAGIC.len()..DERP_MAGIC.len() + 32]
        .try_into()
        .unwrap();
    // FrameClientInfo: our public key + nonce + naclbox(JSON).
    // No meshKey: regular client. canAckPings lets the
    // server measure latency; isProber false.
    let info = serde_json::json!({
        "version": DERP_PROTOCOL_VERSION,
        "canAckPings": true,
        "isProber": false,
    });
    let nonce = random_bytes::<24>();
    let sealed = nacl_box_seal(
        &server_public,
        &config.private_key,
        &nonce,
        info.to_string().as_bytes(),
    )
    .ok_or_else(|| msg("derp handshake: seal ClientInfo failed"))?;
    let mut payload = config.public_key.to_vec();
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&sealed);
    stream
        .write_all(&encode_frame(frame::CLIENT_INFO, &payload))
        .await?;
    stream.flush().await?;
    // FrameServerInfo: nonce + naclbox(JSON).
    let (frame_type, payload) = read_frame(&mut stream, &mut buffered)
        .await
        .ok_or_else(|| msg("derp handshake: closed before ServerInfo"))?;
    if frame_type != frame::SERVER_INFO || payload.len() < 24 + 16 {
        return Err(msg("derp handshake: invalid ServerInfo frame"));
    }
    let server_nonce: [u8; 24] = payload[..24].try_into().unwrap();
    let info_raw = nacl_box_open(
        &server_public,
        &config.private_key,
        &server_nonce,
        &payload[24..],
    )
    .ok_or_else(|| msg("derp handshake: open ServerInfo failed"))?;
    let server_info: serde_json::Value = serde_json::from_slice(&info_raw).unwrap_or_default();
    let _ = server_info["version"].as_u64();
    if !buffered.is_empty() {
        stream = Box::pin(common::prefixed_stream(buffered, stream));
    }
    Ok(stream)
}

async fn read_frame(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    buffered: &mut Vec<u8>,
) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    let mut filled = 0;
    if !buffered.is_empty() {
        let take = buffered.len().min(5);
        header[..take].copy_from_slice(&buffered[..take]);
        buffered.drain(..take);
        filled = take;
    }
    if filled < 5 {
        stream.read_exact(&mut header[filled..]).await.ok()?;
    }
    let len = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    if len > 1024 * 1024 {
        return None;
    }
    let mut payload = vec![0u8; len];
    let mut done = 0;
    if !buffered.is_empty() {
        let take = buffered.len().min(len);
        payload[..take].copy_from_slice(&buffered[..take]);
        buffered.drain(..take);
        done = take;
    }
    if done < len {
        stream.read_exact(&mut payload[done..]).await.ok()?;
    }
    Some((header[0], payload))
}

/// Serve one established DERP connection until it breaks or
/// the owner drops. Returns true when the owner is gone.
async fn serve_derp(
    stream: BoxStream,
    cmd_rx: &mut mpsc::Receiver<DerpCmd>,
    event_tx: &mpsc::Sender<DerpEvent>,
) -> bool {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let mut buffered: Vec<u8> = Vec::new();
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    ping.tick().await;
    let mut last_recv = tokio::time::Instant::now();
    loop {
        tokio::select! {
            frame = read_frame(&mut read_half, &mut buffered) => {
                let Some((frame_type, payload)) = frame else {
                    return false;
                };
                last_recv = tokio::time::Instant::now();
                match frame_type {
                    frame::RECV_PACKET if payload.len() >= 32 => {
                        let src: [u8; 32] = payload[..32].try_into().unwrap();
                        let _ = event_tx.try_send(DerpEvent::Packet {
                            src,
                            packet: payload[32..].to_vec(),
                        });
                    }
                    frame::PEER_GONE if payload.len() >= 32 => {
                        let key: [u8; 32] = payload[..32].try_into().unwrap();
                        let _ = event_tx.try_send(DerpEvent::PeerGone { key });
                    }
                    frame::PEER_PRESENT if payload.len() >= 32 => {
                        let key: [u8; 32] = payload[..32].try_into().unwrap();
                        let _ = event_tx.try_send(DerpEvent::PeerPresent { key });
                    }
                    frame::PING => {
                        if write_half
                            .write_all(&encode_frame(frame::PONG, &payload))
                            .await
                            .is_err()
                        {
                            return false;
                        }
                        let _ = write_half.flush().await;
                    }
                    frame::RESTARTING => return false,
                    _ => {}
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    return true;
                };
                let frame_bytes = match cmd {
                    DerpCmd::Send { dest, packet } => {
                        let mut payload = dest.to_vec();
                        payload.extend_from_slice(&packet);
                        encode_frame(frame::SEND_PACKET, &payload)
                    }
                    DerpCmd::NotePreferred(preferred) => {
                        encode_frame(frame::NOTE_PREFERRED, &[preferred as u8])
                    }
                };
                if write_half.write_all(&frame_bytes).await.is_err() {
                    return false;
                }
                let _ = write_half.flush().await;
            }
            _ = ping.tick() => {
                if last_recv.elapsed() > Duration::from_secs(90) {
                    return false;
                }
                let payload = random_bytes::<8>();
                if write_half
                    .write_all(&encode_frame(frame::PING, &payload))
                    .await
                    .is_err()
                {
                    return false;
                }
                let _ = write_half.flush().await;
            }
        }
    }
}
