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
//! Downlink splice: when the server sends commandPaddingDirect
//! its following bytes are raw inner-TLS records outside the
//! outer TLS. The TLS record layer and this unpadding layer
//! coordinate through `common::VisionSplice` (record-at-a-time
//! handover + ack, principle after clash-rs SplicableTlsStream
//! and meow-rs directional passthrough, implemented
//! independently): this layer acks every plaintext chunk it
//! parses and flags raw mode on the direct block, after which
//! the TLS bridge copies socket bytes through untouched.
//! Uplink never sends commandPaddingEnd/Direct (clash-rs
//! model): Xray splices both directions raw on padding-end,
//! and the uplink cannot leave the outer TLS stream here.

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
                    // Never send padding-end/direct on the
                    // uplink (clash-rs model): Xray answers
                    // padding-end by splicing both directions
                    // raw around the outer TLS, and our uplink
                    // cannot leave the TLS stream (interop
                    // vless-vision timed out with END). Padding
                    // forever is wire-compatible; the server may
                    // still switch the downlink to direct, which
                    // the splice handles. meow-rs sends END only
                    // in its no-raw-write fallback against
                    // servers that keep reading through TLS.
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
    let splice = common::current_vision_splice();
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
            if let Some(splice) = &splice {
                splice.ack(2 + addons_len as u64);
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
                        // Still ack: after padding-end the TLS
                        // bridge keeps record-at-a-time handover
                        // (only direct switches it to raw copy).
                        if let Some(splice) = &splice {
                            splice.ack(n as u64);
                        }
                    }
                }
                continue;
            }
            let chunk_len = match rd.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    pending.extend_from_slice(&chunk[..n]);
                    n as u64
                }
            };
            if !started {
                if pending.len() < 21 {
                    // Partial first block: ack so the TLS bridge
                    // delivers the next record (raw mode can
                    // only start after a complete direct block,
                    // which is acked after parsing below).
                    if let Some(splice) = &splice {
                        splice.ack(chunk_len);
                    }
                    continue;
                }
                if pending[..16] != uuid {
                    // Not padded: treat whole stream as raw.
                    within_padding = false;
                    if app_wr.write_all(&pending).await.is_err() {
                        break;
                    }
                    pending.clear();
                    if let Some(splice) = &splice {
                        splice.ack(chunk_len);
                    }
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
                        // Handled at block completion below;
                        // reaching here means the direct block
                        // was empty.
                        if let Some(splice) = &splice {
                            splice.set_raw_read();
                        }
                        within_padding = false;
                        break;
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
                    if current_command > COMMAND_DIRECT {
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
                if remaining_content == 0
                    && remaining_padding == 0
                    && current_command == COMMAND_DIRECT
                {
                    // Server downlink leaves the outer TLS
                    // after this block: flag raw mode before
                    // acking, so the TLS bridge copies the
                    // following socket bytes untouched. Any
                    // pending bytes were already decrypted
                    // inside this record and are app data.
                    if let Some(splice) = &splice {
                        splice.set_raw_read();
                    }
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
            if let Some(splice) = &splice {
                splice.ack(chunk_len);
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn direct_block_flags_splice_and_raw_bytes_follow() {
        let uuid = [9u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let splice = common::VisionSplice::new();
        let mut stream = common::with_vision_splice(splice.clone(), async move {
            wrap_vless_response(Box::pin(client), Some(uuid))
        })
        .await;
        // Response header, then a padding-direct block, then
        // raw bytes (as the TLS bridge would deliver after
        // switching to raw copy).
        let mut wire = vec![0u8, 0];
        wire.extend_from_slice(&uuid);
        wire.push(COMMAND_DIRECT);
        wire.extend_from_slice(&5u16.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(b"inner");
        server.write_all(&wire).await.unwrap();
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"inner");
        assert!(splice.raw_read(), "direct block must flag splice");
        server.write_all(b"raw-after").await.unwrap();
        let mut got = [0u8; 9];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"raw-after");
    }

    #[tokio::test]
    async fn uplink_never_ends_padding() {
        let uuid = [3u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut stream = wrap_vless_response(Box::pin(client), Some(uuid));
        // Inner ClientHello-ish, then inner application data.
        let mut hello = vec![22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        hello.resize(64, 0);
        stream.write_all(&hello).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        stream
            .write_all(&[23u8, 3, 3, 0, 4, 1, 2, 3, 4])
            .await
            .unwrap();
        // Parse two padding blocks off the wire.
        let mut wire = vec![0u8; 4096];
        let mut filled = 0;
        let mut commands = Vec::new();
        while commands.len() < 2 {
            let n = server.read(&mut wire[filled..]).await.unwrap();
            assert!(n > 0);
            filled += n;
            // Re-parse from scratch each time for simplicity.
            commands.clear();
            let mut pos = 16;
            while pos + 5 <= filled && commands.len() < 2 {
                let command = wire[pos];
                let content = u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]) as usize;
                let padding = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
                if pos + 5 + content + padding > filled {
                    break;
                }
                commands.push(command);
                pos += 5 + content + padding;
            }
        }
        assert_eq!(commands, vec![COMMAND_CONTINUE, COMMAND_CONTINUE]);
    }
}
