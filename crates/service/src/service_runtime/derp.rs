// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- derp (`service/derp`, tailscale `derp`/`derpserver`) ----

/// derp.Magic "DERP🔑".
pub(crate) const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
pub(crate) const DERP_PROTOCOL_VERSION: u64 = 2;

#[allow(dead_code)]
pub(crate) mod derp_frame {
    pub const SERVER_KEY: u8 = 0x01;
    pub const CLIENT_INFO: u8 = 0x02;
    pub const SERVER_INFO: u8 = 0x03;
    pub const SEND_PACKET: u8 = 0x04;
    pub const RECV_PACKET: u8 = 0x05;
    pub const KEEP_ALIVE: u8 = 0x06;
    pub const NOTE_PREFERRED: u8 = 0x07;
    pub const PEER_GONE: u8 = 0x08;
    pub const PEER_PRESENT: u8 = 0x09;
    pub const FORWARD_PACKET: u8 = 0x0a;
    pub const WATCH_CONNS: u8 = 0x10;
    pub const CLOSE_PEER: u8 = 0x11;
    pub const PING: u8 = 0x12;
    pub const PONG: u8 = 0x13;
    pub const HEALTH: u8 = 0x14;
    pub const RESTARTING: u8 = 0x15;
}

/// derp frame: 1-byte type + 4-byte BE length (header excluded).
pub(crate) fn derp_encode_frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(frame_type);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub(crate) struct DerpClient {
    pub(crate) public_key: [u8; 32],
    pub(crate) tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    pub(crate) preferred: AtomicBool,
}

pub(crate) struct DerpState {
    pub(crate) tag: String,
    pub(crate) private_key: [u8; 32],
    pub(crate) public_key: [u8; 32],
    pub(crate) clients: Mutex<HashMap<[u8; 32], Arc<DerpClient>>>,
    pub(crate) watchers: Mutex<Vec<tokio::sync::mpsc::Sender<Vec<u8>>>>,
    pub(crate) verify_keys: Vec<[u8; 32]>,
    /// verify_client_inbound configured (admission source
    /// present even when its users list is empty).
    pub(crate) verify_inbound_configured: bool,
    pub(crate) verify_urls: Vec<(String, http_client::HttpTransport)>,
    /// verify_client_endpoint tags (official Admission
    /// Sources): resolved lazily per admission because
    /// services start before endpoints here; node keys come
    /// from the endpoint's tsnet sidecar netmap view.
    pub(crate) verify_endpoint_tags: Vec<String>,
    /// Remote peer key -> (mesh connection id, frame sender)
    /// (derpserver AddPacketForwarder).
    #[allow(clippy::type_complexity)]
    pub(crate) forwarders: Mutex<HashMap<[u8; 32], (u64, tokio::sync::mpsc::Sender<Vec<u8>>)>>,
    pub(crate) mesh_key: Option<String>,
    pub(crate) home: Option<String>,
}

impl DerpState {
    pub(crate) fn log_tag(&self) -> String {
        common::instance_log_tag("service", "derp", &self.tag)
    }
    pub(crate) fn broadcast_peer_present(&self, client: &DerpClient) {
        let mut payload = client.public_key.to_vec();
        // flags byte after optional IP/port: derpserver sends
        // key only for regular peers in this subset.
        let frame = derp_encode_frame(derp_frame::PEER_PRESENT, &payload);
        payload.clear();
        self.watchers
            .lock()
            .unwrap()
            .retain(|tx| tx.try_send(frame.clone()).is_ok());
    }
    pub(crate) fn broadcast_peer_gone(&self, public_key: &[u8; 32], reason: u8) {
        let mut payload = public_key.to_vec();
        payload.push(reason);
        let frame = derp_encode_frame(derp_frame::PEER_GONE, &payload);
        self.watchers
            .lock()
            .unwrap()
            .retain(|tx| tx.try_send(frame.clone()).is_ok());
    }
}

/// naclbox seal/open (XSalsa20-Poly1305 over Curve25519),
/// matching Go `golang.org/x/crypto/nacl/box`.
pub(crate) fn nacl_box_seal(
    peer_public: &[u8; 32],
    private: &[u8; 32],
    nonce: &[u8; 24],
    message: &[u8],
) -> Option<Vec<u8>> {
    use crypto_box::aead::{Aead, Payload};
    let salsa = crypto_box::SalsaBox::new(
        &crypto_box::PublicKey::from(*peer_public),
        &crypto_box::SecretKey::from(*private),
    );
    salsa
        .encrypt(
            crypto_box::Nonce::from_slice(nonce),
            Payload {
                msg: message,
                aad: &[],
            },
        )
        .ok()
}

pub(crate) fn nacl_box_open(
    peer_public: &[u8; 32],
    private: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    use crypto_box::aead::{Aead, Payload};
    let salsa = crypto_box::SalsaBox::new(
        &crypto_box::PublicKey::from(*peer_public),
        &crypto_box::SecretKey::from(*private),
    );
    salsa
        .decrypt(
            crypto_box::Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &[],
            },
        )
        .ok()
}

pub(crate) fn derp_public_from_private(private: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*private);
    x25519_dalek::PublicKey::from(&secret).to_bytes()
}

/// service/derp/service.go config_path key file:
/// JSON {"PrivateKey":"privkey:<hex>"}.
pub(crate) fn derp_load_or_generate_key(path: &str) -> Result<[u8; 32], CoreError> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let value: serde_json::Value = serde_json::from_str(&content)
                .map_err(|e| msg(format!("derp config_path: {e}")))?;
            let text = value["PrivateKey"]
                .as_str()
                .ok_or_else(|| msg("derp config_path: missing PrivateKey"))?;
            let hex = text
                .strip_prefix("privkey:")
                .ok_or_else(|| msg("derp config_path: invalid PrivateKey"))?;
            let bytes = hex_decode(hex)
                .filter(|b| b.len() == 32)
                .ok_or_else(|| msg("derp config_path: invalid PrivateKey"))?;
            Ok(bytes.try_into().unwrap())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let private = random_bytes::<32>();
            if let Some(parent) = std::path::Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| msg(format!("derp config_path: {e}")))?;
                }
            }
            let content = serde_json::json!({
                "PrivateKey": format!("privkey:{}", hex_encode(&private)),
            });
            std::fs::write(path, serde_json::to_string(&content).unwrap())
                .map_err(|e| msg(format!("derp config_path: {e}")))?;
            Ok(private)
        }
        Err(e) => Err(msg(format!("derp config_path: {e}"))),
    }
}

pub(crate) async fn derp_read_frame(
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

pub(crate) async fn derp_serve_client(
    engine: Arc<ServiceManager>,
    mut stream: BoxStream,
    state: Arc<DerpState>,
    mut buffered: Vec<u8>,
    source: SocketAddr,
) {
    // FrameServerKey: magic + server public key.
    let mut payload = DERP_MAGIC.to_vec();
    payload.extend_from_slice(&state.public_key);
    if stream
        .write_all(&derp_encode_frame(derp_frame::SERVER_KEY, &payload))
        .await
        .is_err()
    {
        return;
    }
    let _ = stream.flush().await;
    // FrameClientInfo: client public key + nonce + naclbox(JSON).
    let Some((frame_type, payload)) = derp_read_frame(&mut stream, &mut buffered).await else {
        return;
    };
    if frame_type != derp_frame::CLIENT_INFO || payload.len() < 32 + 24 + 16 {
        return;
    }
    let client_public: [u8; 32] = payload[..32].try_into().unwrap();
    let nonce: [u8; 24] = payload[32..56].try_into().unwrap();
    let Some(info_raw) = nacl_box_open(&client_public, &state.private_key, &nonce, &payload[56..])
    else {
        return;
    };
    let info: serde_json::Value = serde_json::from_slice(&info_raw).unwrap_or_default();
    let mesh = match (&state.mesh_key, info["meshKey"].as_str()) {
        (Some(expected), Some(given)) => given == expected,
        _ => false,
    };
    // Admission (sing-tailscale derp/admission.go verify):
    // no configured mechanism admits everyone; otherwise
    // any of verify_client_key, a verify_client_endpoint
    // node-key source, or a verify_client_url controller
    // admitting the client is enough. Mesh peers skip.
    if !mesh
        && !(state.verify_keys.is_empty()
            && !state.verify_inbound_configured
            && state.verify_endpoint_tags.is_empty()
            && state.verify_urls.is_empty())
    {
        let mut admitted = state.verify_keys.contains(&client_public);
        if !admitted {
            for tag in &state.verify_endpoint_tags {
                match engine.host().tailscale_node(tag).await {
                    Ok(node) => match node.node_keys().await {
                        Ok(keys) if keys.contains(&client_public) => {
                            admitted = true;
                            break;
                        }
                        Ok(_) => {}
                        Err(error) => {
                            engine.log_tagged(
                                LogLevel::Warn,
                                &state.log_tag(),
                                format!("derp: verify_client_endpoint[{tag}] node keys: {error}"),
                            );
                        }
                    },
                    Err(error) => {
                        engine.log_tagged(
                            LogLevel::Warn,
                            &state.log_tag(),
                            format!("derp: verify_client_endpoint[{tag}]: {error}"),
                        );
                    }
                }
            }
        }
        if admitted {
            // Skip URL controllers (any-of semantics).
        } else if state.verify_urls.is_empty() {
            engine.log_tagged(
                LogLevel::Warn,
                &state.log_tag(),
                format!(
                    "derp: client nodekey:{} not authorized",
                    hex_encode(&client_public)
                ),
            );
            return;
        } else {
            let mut url_admitted = false;
            for (url, client) in &state.verify_urls {
                let body = serde_json::json!({
                    "NodePublic": format!("nodekey:{}", hex_encode(&client_public)),
                    "Source": source.ip().to_string(),
                });
                let response = tokio::time::timeout(
                    Duration::from_secs(5),
                    engine
                        .host()
                        .http_post_json(url, client, body.to_string().as_bytes()),
                )
                .await;
                let allowed = match response {
                    Ok(Ok(response)) if response.status == 200 => {
                        serde_json::from_slice::<serde_json::Value>(
                            &response.body[..response.body.len().min(4096)],
                        )
                        .map(|v| v["Allow"].as_bool().unwrap_or(false))
                        .unwrap_or(false)
                    }
                    Ok(Ok(response)) => {
                        engine.log_tagged(
                            LogLevel::Warn,
                            &state.log_tag(),
                            format!("derp: admission controller: {}", response.status),
                        );
                        false
                    }
                    Ok(Err(e)) => {
                        engine.log_tagged(
                            LogLevel::Warn,
                            &state.log_tag(),
                            format!("derp: admission controller unreachable: {e}"),
                        );
                        false
                    }
                    Err(_) => {
                        engine.log_tagged(
                            LogLevel::Warn,
                            &state.log_tag(),
                            "derp: admission controller timeout".to_string(),
                        );
                        false
                    }
                };
                if allowed {
                    url_admitted = true;
                    break;
                }
            }
            if !url_admitted {
                return;
            }
        }
    }
    // FrameServerInfo: nonce + naclbox(JSON ServerInfo).
    let server_info = serde_json::json!({ "version": DERP_PROTOCOL_VERSION });
    let nonce = random_bytes::<24>();
    let Some(sealed) = nacl_box_seal(
        &client_public,
        &state.private_key,
        &nonce,
        server_info.to_string().as_bytes(),
    ) else {
        return;
    };
    let mut payload = nonce.to_vec();
    payload.extend_from_slice(&sealed);
    if stream
        .write_all(&derp_encode_frame(derp_frame::SERVER_INFO, &payload))
        .await
        .is_err()
    {
        return;
    }
    let _ = stream.flush().await;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let client = Arc::new(DerpClient {
        public_key: client_public,
        tx: tx.clone(),
        preferred: AtomicBool::new(false),
    });
    state
        .clients
        .lock()
        .unwrap()
        .insert(client_public, client.clone());
    state.broadcast_peer_present(&client);

    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let writer = runtime::spawn_scoped(async move {
        while let Some(frame) = rx.recv().await {
            if write_half.write_all(&frame).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    });
    // KeepAlive every 60s (derp.KeepAlive).
    let keepalive = {
        let tx = tx.clone();
        runtime::spawn_scoped(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                if tx
                    .send(derp_encode_frame(derp_frame::KEEP_ALIVE, &[]))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        })
    };

    loop {
        let Some((frame_type, payload)) = derp_read_frame(&mut read_half, &mut buffered).await
        else {
            break;
        };
        match frame_type {
            derp_frame::SEND_PACKET => {
                if payload.len() < 32 {
                    continue;
                }
                let dest: [u8; 32] = payload[..32].try_into().unwrap();
                let peer = state.clients.lock().unwrap().get(&dest).cloned();
                match peer {
                    Some(peer) => {
                        // FrameRecvPacket v2: src key + packet.
                        let mut out = client_public.to_vec();
                        out.extend_from_slice(&payload[32..]);
                        let _ = peer
                            .tx
                            .try_send(derp_encode_frame(derp_frame::RECV_PACKET, &out));
                    }
                    None => {
                        // Mesh forwarder (derpserver
                        // AddPacketForwarder): ForwardPacket
                        // src+dst+packet to the mesh peer.
                        let forwarder = state
                            .forwarders
                            .lock()
                            .unwrap()
                            .get(&dest)
                            .map(|(_, tx)| tx.clone());
                        match forwarder {
                            Some(forwarder) => {
                                let mut out = client_public.to_vec();
                                out.extend_from_slice(&dest);
                                out.extend_from_slice(&payload[32..]);
                                let _ = forwarder
                                    .try_send(derp_encode_frame(derp_frame::FORWARD_PACKET, &out));
                            }
                            None => {
                                let mut out = dest.to_vec();
                                out.push(0x01); // peerGoneReasonNotHere
                                let _ = tx.try_send(derp_encode_frame(derp_frame::PEER_GONE, &out));
                            }
                        }
                    }
                }
            }
            derp_frame::FORWARD_PACKET => {
                // Mesh only: src + dst + packet -> RecvPacket.
                if !mesh || payload.len() < 64 {
                    continue;
                }
                let dest: [u8; 32] = payload[32..64].try_into().unwrap();
                if let Some(peer) = state.clients.lock().unwrap().get(&dest).cloned() {
                    let mut out = payload[..32].to_vec();
                    out.extend_from_slice(&payload[64..]);
                    let _ = peer
                        .tx
                        .try_send(derp_encode_frame(derp_frame::RECV_PACKET, &out));
                }
            }
            derp_frame::PING => {
                let _ = tx.try_send(derp_encode_frame(derp_frame::PONG, &payload));
            }
            derp_frame::NOTE_PREFERRED => {
                if let Some(flag) = payload.first() {
                    client.preferred.store(*flag != 0, Ordering::Relaxed);
                }
            }
            derp_frame::WATCH_CONNS => {
                if mesh {
                    state.watchers.lock().unwrap().push(tx.clone());
                    for peer in state.clients.lock().unwrap().values() {
                        let frame = derp_encode_frame(derp_frame::PEER_PRESENT, &peer.public_key);
                        let _ = tx.try_send(frame);
                    }
                }
            }
            derp_frame::CLOSE_PEER if mesh && payload.len() >= 32 => {
                let dest: [u8; 32] = payload[..32].try_into().unwrap();
                if let Some(peer) = state.clients.lock().unwrap().remove(&dest) {
                    drop(peer);
                    state.broadcast_peer_gone(&dest, 0x00);
                }
            }
            _ => {}
        }
    }
    keepalive.abort();
    writer.abort();
    let removed = state.clients.lock().unwrap().remove(&client_public);
    if removed.is_some() {
        state.broadcast_peer_gone(&client_public, 0x00);
    }
}

pub(crate) async fn handle_derp_http(
    engine: Arc<ServiceManager>,
    mut stream: BoxStream,
    state: Arc<DerpState>,
    source: SocketAddr,
) {
    let Some((request, rest)) = read_http_request(&mut stream, 64 * 1024).await else {
        return;
    };
    match request.path.as_str() {
        "/derp/probe" | "/derp/latency-check" => {
            write_http_response(&mut stream, 200, "text/plain", b"", &[]).await;
        }
        "/robots.txt" => {
            write_http_response(
                &mut stream,
                200,
                "text/plain",
                b"User-agent: *\nDisallow: /\n",
                &[],
            )
            .await;
        }
        "/generate_204" => {
            write_http_response(&mut stream, 204, "text/plain", b"", &[]).await;
        }
        "/bootstrap-dns" => {
            // service/derp/service.go bootstrapDNSHandler.
            let Some(domain) = request.query.get("q") else {
                write_json(&mut stream, 200, &serde_json::json!({}), &[]).await;
                return;
            };
            let domain = domain.clone();
            let mut addrs: Vec<String> = Vec::new();
            for qtype in [1u16, 28] {
                let query = common::Message::query(0, &domain, qtype);
                if let Ok(response) = engine.host().dns_exchange(&query, "derp").await {
                    for record in &response.answers {
                        if let Some(ip) = record.ip() {
                            addrs.push(ip.to_string());
                        }
                    }
                }
            }
            write_json(&mut stream, 200, &serde_json::json!({ domain: addrs }), &[]).await;
        }
        "/" => match state.home.as_deref() {
            None | Some("") => {
                write_http_response(
                    &mut stream,
                    200,
                    "text/html",
                    b"<html><body><h1>DERP</h1><p>This is a DERP relay server.</p></body></html>",
                    &[],
                )
                .await;
            }
            Some("blank") => {
                write_http_response(&mut stream, 200, "text/html", b"", &[]).await;
            }
            Some(url) if url.starts_with("http://") || url.starts_with("https://") => {
                write_http_response(
                    &mut stream,
                    302,
                    "text/plain",
                    b"",
                    &[("Location".into(), url.to_string())],
                )
                .await;
            }
            Some(other) => {
                write_http_response(
                    &mut stream,
                    500,
                    "text/plain",
                    format!("invalid home value: {other}\n").as_bytes(),
                    &[],
                )
                .await;
            }
        },
        "/derp" => {
            let upgrade = request
                .header("upgrade")
                .unwrap_or_default()
                .to_ascii_lowercase();
            if upgrade == "websocket" {
                // Deviation: websocket DERP framing is not
                // ported; plain DERP upgrade is.
                write_http_response(
                    &mut stream,
                    426,
                    "text/plain",
                    b"DERP requires connection upgrade\n",
                    &[],
                )
                .await;
                return;
            }
            if upgrade != "derp" {
                write_http_response(
                    &mut stream,
                    426,
                    "text/plain",
                    b"DERP requires connection upgrade\n",
                    &[],
                )
                .await;
                return;
            }
            let fast_start = request.header("derp-fast-start") == Some("1");
            if !fast_start {
                // derpserver/handler.go 101 response.
                let head = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Version: {DERP_PROTOCOL_VERSION}\r\nDerp-Public-Key: {}\r\n\r\n",
                    hex_encode(&state.public_key)
                );
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            derp_serve_client(engine, stream, state, rest, source).await;
        }
        _ => {
            write_http_response(&mut stream, 404, "text/plain", b"404 page not found\n", &[]).await;
        }
    }
}
