use crate::tls::tls_wrap;
use common::{msg, BoxStream, CoreError};
use option::{TlsOptions, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// transport/v2raywebsocket client: HTTP upgrade + masked binary frames.
pub async fn ws_wrap(
    mut stream: BoxStream,
    transport: &Transport,
    host: &str,
) -> Result<BoxStream, CoreError> {
    let Transport::WebSocket { path, headers } = transport;
    let path = path.as_deref().unwrap_or("/");
    let key = base64_encode(&random_bytes(16));
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    // Read response head; keep any bytes past it as first frame data.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("ws: empty upgrade response"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(msg("ws: upgrade response too large"));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    if !head.starts_with("HTTP/1.1 101") {
        return Err(msg(format!(
            "ws: upgrade rejected: {}",
            head.lines().next().unwrap_or("")
        )));
    }
    let leftover = buf[head_end..].to_vec();
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    // app -> ws frames (masked, binary)
    tokio::spawn(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mask = random_bytes(4);
                    let mut frame = vec![0x82u8];
                    if n < 126 {
                        frame.push(0x80 | n as u8);
                    } else if n <= 0xFFFF {
                        frame.push(0x80 | 126);
                        frame.extend_from_slice(&(n as u16).to_be_bytes());
                    } else {
                        frame.push(0x80 | 127);
                        frame.extend_from_slice(&(n as u64).to_be_bytes());
                    }
                    frame.extend_from_slice(&mask);
                    frame.extend(buf[..n].iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    // ws frames -> app
    tokio::spawn(async move {
        let mut pending = leftover;
        let mut chunk = [0u8; 16 * 1024];
        'outer: loop {
            // Parse one frame from pending, refilling as needed.
            let frame = loop {
                if let Some(f) = try_parse_frame(&mut pending) {
                    break f;
                }
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            };
            let (opcode, payload) = frame;
            match opcode {
                0x0..=0x2 => {
                    if app_wr.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                0x8 => break,
                _ => {} // ping/pong: official replies pong; omitted, servers tolerate
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

/// Returns (opcode, payload) if a full frame is buffered.
fn try_parse_frame(buf: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    let mut len = (buf[1] & 0x7F) as usize;
    let mut pos = 2;
    if len == 126 {
        if buf.len() < pos + 2 {
            return None;
        }
        len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
    } else if len == 127 {
        if buf.len() < pos + 8 {
            return None;
        }
        len = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
    }
    let mask = if masked {
        if buf.len() < pos + 4 {
            return None;
        }
        let m: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
        pos += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < pos + len {
        return None;
    }
    let mut payload: Vec<u8> = buf.drain(..pos + len).skip(pos).collect();
    if let Some(mask) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some((opcode, payload))
}

/// Layer tls + transport like official outbound constructors.
pub async fn wrap_tls_transport(
    mut stream: BoxStream,
    tls: Option<&TlsOptions>,
    transport: Option<&Transport>,
    server: &str,
) -> Result<BoxStream, CoreError> {
    if let Some(tls) = tls.filter(|t| t.enabled) {
        stream = tls_wrap(stream, tls, server).await?;
    }
    if let Some(transport) = transport {
        let host = tls
            .and_then(|t| t.server_name.clone())
            .unwrap_or_else(|| server.to_string());
        stream = ws_wrap(stream, transport, &host).await?;
    }
    Ok(stream)
}
