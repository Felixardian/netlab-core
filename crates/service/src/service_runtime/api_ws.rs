// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- websocket framing (RFC 6455; shared by the api
// grpc-websockets bridge and the ocm relay) ----

pub(crate) struct WsFrame {
    pub(crate) fin: bool,
    pub(crate) opcode: u8,
    pub(crate) payload: Vec<u8>,
}

/// Read one frame; `buffered` carries bytes read past the
/// HTTP upgrade head / previous frame. None on EOF, protocol
/// error, or a payload over `max_payload`.
pub(crate) async fn ws_read_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buffered: &mut Vec<u8>,
    max_payload: usize,
) -> Option<WsFrame> {
    async fn fill<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
        buffered: &mut Vec<u8>,
        count: usize,
    ) -> bool {
        let mut chunk = [0u8; 16384];
        while buffered.len() < count {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => buffered.extend_from_slice(&chunk[..n]),
            }
        }
        true
    }
    if !fill(reader, buffered, 2).await {
        return None;
    }
    let fin = buffered[0] & 0x80 != 0;
    let opcode = buffered[0] & 0x0f;
    let masked = buffered[1] & 0x80 != 0;
    let mut length = (buffered[1] & 0x7f) as usize;
    let mut header_len = 2;
    if length == 126 {
        if !fill(reader, buffered, 4).await {
            return None;
        }
        length = u16::from_be_bytes([buffered[2], buffered[3]]) as usize;
        header_len = 4;
    } else if length == 127 {
        if !fill(reader, buffered, 10).await {
            return None;
        }
        length = u64::from_be_bytes(buffered[2..10].try_into().unwrap()) as usize;
        header_len = 10;
    }
    if length > max_payload || (opcode >= 8 && (!fin || length > 125)) {
        return None;
    }
    let mask_len = if masked { 4 } else { 0 };
    if !fill(reader, buffered, header_len + mask_len + length).await {
        return None;
    }
    let mask: Vec<u8> = buffered[header_len..header_len + mask_len].to_vec();
    let mut payload: Vec<u8> =
        buffered[header_len + mask_len..header_len + mask_len + length].to_vec();
    buffered.drain(..header_len + mask_len + length);
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Some(WsFrame {
        fin,
        opcode,
        payload,
    })
}

pub(crate) fn ws_encode_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    let mask_bit = if mask { 0x80 } else { 0 };
    if payload.len() < 126 {
        out.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask {
        let key = random_bytes::<4>();
        out.extend_from_slice(&key);
        out.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ key[index % 4]),
        );
    } else {
        out.extend_from_slice(payload);
    }
    out
}

pub(crate) fn ws_accept_key(key: &str) -> String {
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&hasher.finalize())
}

/// gRPC-Web over websocket (`service/api/web_bridge_websocket.go`):
/// subprotocol `grpc-websockets`, first binary message is the
/// request metadata (MIME header block), later binary messages
/// are `0 || body` or a single `1` half-close byte; the server
/// replies with a header metadata frame, gRPC-Web data frames
/// and a trailer metadata frame, pinging every 30s. Read
/// limit 4MiB per message.
pub(crate) async fn handle_api_websocket(
    engine: Arc<ServiceManager>,
    stream: BoxStream,
    service: Arc<common::Service>,
    request: HttpRequest,
    rest: Vec<u8>,
    cors: &[(String, String)],
) {
    let Some(key) = request.header("sec-websocket-key") else {
        return;
    };
    let mut head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: grpc-websockets\r\n",
        ws_accept_key(key)
    );
    for (name, value) in cors {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    if write_half.write_all(head.as_bytes()).await.is_err() || write_half.flush().await.is_err() {
        return;
    }
    let mut buffered = rest;
    // Reassemble one (possibly fragmented) binary message.
    async fn next_message<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
        buffered: &mut Vec<u8>,
    ) -> Option<(u8, Vec<u8>)> {
        let mut opcode = 0u8;
        let mut payload = Vec::new();
        loop {
            let frame = ws_read_frame(reader, buffered, 1 << 22).await?;
            match frame.opcode {
                8 => return None,
                9 | 10 => continue,
                0 => payload.extend_from_slice(&frame.payload),
                op => {
                    opcode = op;
                    payload = frame.payload;
                }
            }
            if frame.fin {
                return Some((opcode, payload));
            }
            if payload.len() > 1 << 22 {
                return None;
            }
        }
    }
    let Some((opcode, first)) = next_message(&mut read_half, &mut buffered).await else {
        return;
    };
    if opcode != 2 {
        return;
    }
    // Metadata header block (parseWebSocketHeader).
    let metadata_text = String::from_utf8_lossy(&first).into_owned();
    let mut metadata: HashMap<String, String> = HashMap::new();
    for line in metadata_text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            metadata.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let authorized = match &service.secret {
        None => true,
        Some(secret) => {
            metadata.get("authorization").map(String::as_str) == Some(&format!("Bearer {secret}"))
        }
    };
    // Body messages until half-close or one complete gRPC
    // frame (server-streaming requests are a single message;
    // the client may keep the socket open afterwards).
    let mut body: Vec<u8> = Vec::new();
    let mut half_closed = false;
    while !half_closed {
        if body.len() >= 5 {
            let len = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
            if body.len() >= 5 + len {
                break;
            }
        }
        match next_message(&mut read_half, &mut buffered).await {
            Some((2, message)) => match message.first() {
                Some(0) => body.extend_from_slice(&message[1..]),
                Some(1) => half_closed = true,
                _ => {}
            },
            _ => return,
        }
    }
    let payload = grpc_web_unframe(&body).unwrap_or_default();
    let method = request
        .path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    let known_service = request.path.contains("daemon.StartedService")
        || request.path.contains("grpc.health.v1.Health");
    // Header metadata frame (webSocketResponseWriter.WriteHeader).
    let header_frame = grpc_web_frame(b"Content-Type: application/grpc\r\n", true);
    if write_half
        .write_all(&ws_encode_frame(2, &header_frame, false))
        .await
        .is_err()
    {
        return;
    }
    let _ = write_half.flush().await;
    let (status, message) = if !authorized {
        (GRPC_UNAUTHENTICATED, "invalid authorization".to_string())
    } else if !known_service {
        (
            GRPC_UNIMPLEMENTED,
            format!("unknown service {}", request.path),
        )
    } else if api_is_streaming_method(&method) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        // Bidi methods (ProvideUSBDevices, tailscale ssh,
        // taildrop send): client messages keep arriving as
        // websocket data frames.
        let mut usb_client_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>> = None;
        let producer = if api_is_bidi_method(&method) {
            let (client_tx, client_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            if !payload.is_empty() {
                let _ = client_tx.try_send(payload.clone());
            }
            usb_client_tx = Some(client_tx);
            runtime::spawn_scoped(api_bidi_produce(
                engine.clone(),
                method.clone(),
                client_rx,
                tx,
            ))
        } else {
            runtime::spawn_scoped(api_stream_produce(
                engine.clone(),
                method.clone(),
                payload.clone(),
                tx,
            ))
        };
        let mut usb_buffer: Vec<u8> = Vec::new();
        let mut ping = tokio::time::interval(Duration::from_secs(30));
        ping.tick().await;
        let mut client_gone = false;
        loop {
            tokio::select! {
                item = rx.recv() => {
                    match item {
                        Some(message) => {
                            let frame = grpc_web_frame(&message, false);
                            if write_half.write_all(&ws_encode_frame(2, &frame, false)).await.is_err() {
                                client_gone = true;
                                break;
                            }
                            let _ = write_half.flush().await;
                        }
                        None => break,
                    }
                }
                frame = ws_read_frame(&mut read_half, &mut buffered, 1 << 22) => {
                    match frame {
                        Some(frame) if frame.opcode == 9 => {
                            let pong = ws_encode_frame(10, &frame.payload, false);
                            if write_half.write_all(&pong).await.is_err() {
                                client_gone = true;
                                break;
                            }
                            let _ = write_half.flush().await;
                        }
                        Some(frame) if frame.opcode == 8 => {
                            client_gone = true;
                            break;
                        }
                        Some(frame) if frame.opcode == 2 => {
                            // Bidi client data (grpc-websockets:
                            // 0=data, 1=half-close).
                            match frame.payload.first() {
                                Some(0) => {
                                    usb_buffer.extend_from_slice(&frame.payload[1..]);
                                    loop {
                                        if usb_buffer.len() < 5 {
                                            break;
                                        }
                                        let len = u32::from_be_bytes(
                                            usb_buffer[1..5].try_into().unwrap(),
                                        ) as usize;
                                        if usb_buffer.len() < 5 + len {
                                            break;
                                        }
                                        let message =
                                            usb_buffer[5..5 + len].to_vec();
                                        usb_buffer.drain(..5 + len);
                                        if let Some(client_tx) = &usb_client_tx {
                                            let _ = client_tx.try_send(message);
                                        }
                                    }
                                }
                                Some(1) => {
                                    usb_client_tx = None;
                                }
                                _ => {}
                            }
                        }
                        Some(_) => {}
                        None => {
                            client_gone = true;
                            break;
                        }
                    }
                }
                _ = ping.tick() => {
                    if write_half.write_all(&ws_encode_frame(9, &[], false)).await.is_err() {
                        client_gone = true;
                        break;
                    }
                    let _ = write_half.flush().await;
                }
            }
        }
        drop(rx);
        let result = producer.await.unwrap_or((GRPC_OK, String::new()));
        if client_gone {
            return;
        }
        result
    } else {
        let (status, message, response) =
            if request.path.contains("grpc.health.v1.Health") && method == "Check" {
                let mut out = Vec::new();
                proto_wire::int32(&mut out, 1, 1);
                (GRPC_OK, String::new(), out)
            } else {
                api_dispatch(&engine, &method, &payload).await
            };
        if status == GRPC_OK {
            let frame = grpc_web_frame(&response, false);
            if write_half
                .write_all(&ws_encode_frame(2, &frame, false))
                .await
                .is_err()
            {
                return;
            }
            let _ = write_half.flush().await;
        }
        (status, message)
    };
    // Trailer metadata frame + normal close (1000).
    let trailer = format!("grpc-status: {status}\r\ngrpc-message: {message}\r\n");
    let trailer_frame = grpc_web_frame(trailer.as_bytes(), true);
    let _ = write_half
        .write_all(&ws_encode_frame(2, &trailer_frame, false))
        .await;
    let _ = write_half
        .write_all(&ws_encode_frame(8, &1000u16.to_be_bytes(), false))
        .await;
    let _ = write_half.flush().await;
}
