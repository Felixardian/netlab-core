//! XTLS Vision padding data plane (sing-vmess `vless/vision.go`,
//! `vless/client.go` prepareConn, `vless/protocol.go` response).
//!
//! Padding format: first block prefixed with the user UUID, then
//! blocks of [command u8][content len u16 BE][padding len u16 BE]
//! [content][padding]. Commands: 0 continue, 1 padding-direct,
//! 2 padding-end. Write side filters the first 8 packets for
//! inner TLS (ClientHello / ServerHello, TLS 1.3 supported
//! versions) like filterTLS; padding length: content < 900 and
//! inner TLS -> pad to 900+rand(500), else rand(256). Content is
//! reshaped into 8192-byte chunks (xrayChunkSize).
//!
//! Deviation (explicit): official VisionConn can switch to
//! "direct" mode, splicing inner TLS records around the outer TLS
//! connection (needs raw socket + TLS input buffers). Our stream
//! is already TLS-decrypted and opaque, so we never send
//! commandPaddingDirect; when inner TLS application data is seen
//! we send commandPaddingEnd and keep using the outer TLS, which
//! is wire-compatible with servers (they stop unpadding and keep
//! reading through TLS) but loses the splice speedup. If a server
//! nevertheless sends commandPaddingDirect, following bytes would
//! be raw inner records outside the outer TLS and cannot be read
//! through this stream; that case errors by closing the read side.

use common::BoxStream;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const COMMAND_CONTINUE: u8 = 0;
const COMMAND_DIRECT: u8 = 2;
const COMMAND_END: u8 = 1;
const CHUNK: usize = 8192;

#[derive(Default)]
struct Filter {
    packets_left: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    remaining_server_hello: i32,
    cipher: u16,
}

impl Filter {
    fn new() -> Self {
        Self {
            packets_left: 8,
            remaining_server_hello: -1,
            ..Default::default()
        }
    }
    /// vision.go filterTLS (single buffer).
    fn filter(&mut self, buffer: &[u8]) {
        if self.packets_left <= 0 {
            return;
        }
        self.packets_left -= 1;
        if buffer.len() > 6 {
            if buffer[0] == 22 && buffer[1] == 3 && buffer[2] == 3 {
                self.is_tls = true;
                if buffer[5] == 2 {
                    self.is_tls12_or_above = true;
                    self.remaining_server_hello =
                        (((buffer[3] as i32) << 8) | buffer[4] as i32) + 5;
                    if buffer.len() >= 79 && self.remaining_server_hello >= 79 {
                        let session_id_len = buffer[43] as usize;
                        if buffer.len() >= 43 + session_id_len + 3 {
                            self.cipher = u16::from_be_bytes([
                                buffer[43 + session_id_len + 1],
                                buffer[43 + session_id_len + 2],
                            ]);
                        }
                    }
                }
            } else if buffer[0] == 22 && buffer[1] == 3 && buffer[5] == 1 {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(buffer.len());
            self.remaining_server_hello -= end as i32;
            // tls13SupportedVersions = 00 2b 00 02 03 04
            if buffer[..end]
                .windows(6)
                .any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
            {
                if [0x1301, 0x1302, 0x1303].contains(&self.cipher) {
                    self.enable_xtls = true;
                }
                self.packets_left = 0;
            } else if self.remaining_server_hello == 0 {
                self.packets_left = 0;
            }
        }
    }
}

fn padding_block(uuid: Option<&[u8; 16]>, command: u8, content: &[u8], is_tls: bool) -> Vec<u8> {
    let rand = transport::tls13::rand_bytes(2);
    let padding_len = if content.len() < 900 && is_tls {
        900 - content.len() + ((rand[0] as usize * 256 + rand[1] as usize) % 500)
    } else {
        rand[0] as usize
    };
    let mut out = Vec::new();
    if let Some(uuid) = uuid {
        out.extend_from_slice(uuid);
    }
    out.push(command);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding_len, 0);
    out
}

/// Wrap a vless stream (request already written) with response
/// consumption and, for vision flow, the padding data plane.
/// Without vision only the response header [version][addons len]
/// [addons] is consumed (vless/protocol.go ReadResponse).
pub fn wrap_vless_response(stream: BoxStream, vision_uuid: Option<[u8; 16]>) -> BoxStream {
    wrap_vless(stream, vision_uuid, true)
}

/// Server side (sing-vmess vless/server.go): request header
/// already consumed, response header written by the caller;
/// padding data plane in both directions.
pub fn wrap_vless_server(stream: BoxStream, uuid: [u8; 16]) -> BoxStream {
    wrap_vless(stream, Some(uuid), false)
}

fn wrap_vless(
    stream: BoxStream,
    vision_uuid: Option<[u8; 16]>,
    consume_response: bool,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(1024 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let filter = Arc::new(Mutex::new(Filter::new()));
    let write_filter = filter.clone();
    tokio::spawn(async move {
        let mut is_padding = vision_uuid.is_some();
        let mut write_uuid = vision_uuid;
        let mut buf = [0u8; CHUNK];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let data = &buf[..n];
                    if !is_padding {
                        if wr.write_all(data).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let (is_tls, is_tls12, packets_left) = {
                        let mut f = write_filter.lock().unwrap();
                        f.filter(data);
                        (f.is_tls, f.is_tls12_or_above, f.packets_left)
                    };
                    // Never send padding-end/direct: official
                    // peers answer padding-end by switching the
                    // response to direct splice (raw bytes around
                    // the outer TLS), which this opaque TLS stream
                    // cannot read (interop: vless-vision large
                    // transfer closed after the first END block).
                    // Padding forever is wire-compatible; cost is
                    // per-block overhead (module deviation).
                    let command = COMMAND_CONTINUE;
                    let _ = (is_tls12, packets_left);
                    let block = padding_block(write_uuid.as_ref(), command, data, is_tls);
                    write_uuid = None;
                    let wr_result = wr.write_all(&block).await;
                    if wr_result.is_err() {
                        break;
                    }
                    if command == COMMAND_END {
                        is_padding = false;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    tokio::spawn(async move {
        if consume_response {
            // ReadResponse: version + addons length + addons.
            let mut head = [0u8; 2];
            if rd.read_exact(&mut head).await.is_err() {
                let _ = app_wr.shutdown().await;
                return;
            }
            let addons_len = head[1] as usize;
            if addons_len > 0 {
                let mut addons = vec![0u8; addons_len];
                if rd.read_exact(&mut addons).await.is_err() {
                    let _ = app_wr.shutdown().await;
                    return;
                }
            }
        }
        let Some(uuid) = vision_uuid else {
            let _ = tokio::io::copy(&mut rd, &mut app_wr).await;
            let _ = app_wr.shutdown().await;
            return;
        };
        // Unpadding state machine (vision.go unPadding).
        let mut pending: Vec<u8> = Vec::new();
        let mut started = false;
        let mut remaining_content: i64 = -1;
        let mut remaining_padding: i64 = -1;
        let mut current_command: u8 = 0;
        let mut within_padding = true;
        let mut chunk = [0u8; CHUNK];
        'outer: loop {
            if !within_padding {
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if app_wr.write_all(&chunk[..n]).await.is_err() {
                            break;
                        }
                    }
                }
                continue;
            }
            match rd.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => pending.extend_from_slice(&chunk[..n]),
            }
            if !started {
                if pending.len() < 21 {
                    continue;
                }
                if pending[..16] != uuid {
                    // Not padded: treat whole stream as raw.
                    within_padding = false;
                    if app_wr.write_all(&pending).await.is_err() {
                        break;
                    }
                    pending.clear();
                    continue;
                }
                pending.drain(..16);
                started = true;
                remaining_content = 0;
                remaining_padding = 0;
            }
            loop {
                if remaining_content <= 0 && remaining_padding <= 0 {
                    if current_command == COMMAND_DIRECT {
                        // Server switched to direct splice; raw
                        // records bypass outer TLS, cannot read
                        // through this stream (module deviation). break 'outer;
                    }
                    if current_command == COMMAND_END && started && pending.is_empty() {
                        within_padding = false;
                        break;
                    }
                    if pending.len() < 5 {
                        break;
                    }
                    current_command = pending[0];
                    remaining_content = u16::from_be_bytes([pending[1], pending[2]]) as i64;
                    remaining_padding = u16::from_be_bytes([pending[3], pending[4]]) as i64;
                    pending.drain(..5);
                    if current_command > COMMAND_END {
                        break 'outer;
                    }
                } else if remaining_content > 0 {
                    if pending.is_empty() {
                        break;
                    }
                    let take = (remaining_content as usize).min(pending.len());
                    let data: Vec<u8> = pending.drain(..take).collect();
                    {
                        let mut f = filter.lock().unwrap();
                        f.filter(&data);
                    }
                    if app_wr.write_all(&data).await.is_err() {
                        break 'outer;
                    }
                    remaining_content -= take as i64;
                } else {
                    if pending.is_empty() {
                        break;
                    }
                    let take = (remaining_padding as usize).min(pending.len());
                    pending.drain(..take);
                    remaining_padding -= take as i64;
                }
                if remaining_content == 0
                    && remaining_padding == 0
                    && current_command == COMMAND_END
                {
                    within_padding = false;
                    if !pending.is_empty() {
                        let data = std::mem::take(&mut pending);
                        if app_wr.write_all(&data).await.is_err() {
                            break 'outer;
                        }
                    }
                    break;
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}
