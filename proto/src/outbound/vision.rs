//! XTLS Vision padding data plane (sing-vmess `vless/vision.go`,
//! `vless/client.go` prepareConn, `vless/protocol.go` response).
//!
//! Padding format: first block prefixed with the user UUID, then
//! blocks of [command u8][content len u16 BE][padding len u16 BE]
//! [content][padding]. Commands: 0 continue, 1 padding-end,
//! 2 padding-direct. Write side filters the first 8 packets for
//! inner TLS (ClientHello / ServerHello, TLS 1.3 supported
//! versions) like filterTLS; padding length: content < 900 and
//! inner TLS -> pad to 900+rand(500), else rand(256). Content is
//! reshaped into 8192-byte chunks (xrayChunkSize).
//!
//! Splice: when either side sends commandPaddingDirect its
//! following bytes in that direction are raw inner-TLS
//! records outside the outer TLS (vision.go Read directRead /
//! Write directWrite). The TLS record layer and this padding
//! layer coordinate through `common::VisionSplice`
//! (record-at-a-time handover + ack, principle after clash-rs
//! SplicableTlsStream, implemented independently): the read
//! side acks every plaintext chunk it parses and flags raw
//! mode on the server's direct block; the write side sends
//! its own direct block for the first inner application-data
//! record when XTLS is enabled (TLS 1.3 ServerHello seen),
//! waits for the TLS bridge to ack the encrypted flush, and
//! only then flags raw write. Without XTLS (TLS 1.2 or
//! non-TLS) the write side sends commandPaddingEnd and keeps
//! writing unpadded inside the outer TLS, as vision.go does.
//! Padding the uplink forever instead broke servers that had
//! switched their downlink to direct: the first inner
//! application data after the handshake (e.g. a urltest HEAD)
//! failed with inner-TLS "cannot decrypt peer's message".

use common::BoxStream;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const COMMAND_CONTINUE: u8 = 0;
const COMMAND_DIRECT: u8 = 2;
const COMMAND_END: u8 = 1;
const CHUNK: usize = 8192;

#[derive(Default)]
struct Filter {
    /// Separate counters per direction: a shared counter was
    /// drained by both sides, so small handshake fragments
    /// could exhaust filtering before the ServerHello was
    /// parsed and XTLS never enabled (uplink then sent
    /// padding-end to a server that had spliced direct,
    /// surfacing as inner-TLS decrypt failure at HEAD).
    read_packets_left: i32,
    write_packets_left: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    cipher: u16,
    /// Reassembled ServerHello record: padding-block content
    /// fragments are arbitrary, so the cipher offset and the
    /// supported_versions extension may straddle fragments.
    /// Parsing only the first fragment (and requiring >=79
    /// bytes in it) missed both in that case.
    server_hello: Vec<u8>,
    server_hello_expected: usize,
    server_hello_done: bool,
}

impl Filter {
    fn new() -> Self {
        Self {
            read_packets_left: 8,
            write_packets_left: 8,
            ..Default::default()
        }
    }

    fn packets_left(&self) -> i32 {
        self.write_packets_left
    }

    /// vision.go filterTLS, write direction (ClientHello).
    fn filter_write(&mut self, buffer: &[u8]) {
        if self.write_packets_left <= 0 {
            return;
        }
        self.write_packets_left -= 1;
        if buffer.len() > 6
            && buffer[0] == 22
            && buffer[1] == 3
            && (buffer[2] == 3 || buffer[5] == 1)
        {
            self.is_tls = true;
        }
    }

    /// vision.go filterTLS, read direction (ServerHello).
    /// A ServerHello is always parsed until complete, even if
    /// the packet budget ran out on earlier fragments.
    fn filter_read(&mut self, buffer: &[u8]) {
        if self.server_hello_expected > 0 && !self.server_hello_done {
            let want = self.server_hello_expected - self.server_hello.len();
            let take = want.min(buffer.len());
            self.server_hello.extend_from_slice(&buffer[..take]);
            self.parse_server_hello();
            return;
        }
        if self.server_hello_done {
            return;
        }
        let is_server_hello = buffer.len() > 6
            && buffer[0] == 22
            && buffer[1] == 3
            && buffer[2] == 3
            && buffer[5] == 2;
        if !is_server_hello {
            if self.read_packets_left > 0 {
                self.read_packets_left -= 1;
                if buffer.len() > 6 && buffer[0] == 22 && buffer[1] == 3 {
                    self.is_tls = true;
                }
            }
            return;
        }
        self.is_tls = true;
        self.is_tls12_or_above = true;
        self.server_hello_expected = (((buffer[3] as usize) << 8) | buffer[4] as usize) + 5;
        let take = self.server_hello_expected.min(buffer.len());
        self.server_hello.extend_from_slice(&buffer[..take]);
        self.parse_server_hello();
    }

    fn parse_server_hello(&mut self) {
        let buffer = &self.server_hello;
        // Cipher sits after version+random+session id; parse as
        // soon as those bytes have arrived, whatever the
        // fragment size (the old >=79-in-first-fragment rule
        // missed short session ids and split records).
        if self.cipher == 0 && buffer.len() > 43 {
            let session_id_len = buffer[43] as usize;
            if buffer.len() >= 44 + session_id_len + 2 {
                self.cipher =
                    u16::from_be_bytes([buffer[44 + session_id_len], buffer[45 + session_id_len]]);
            }
        }
        // tls13SupportedVersions = 00 2b 00 02 03 04, searched
        // in the reassembled record so a split across padding
        // fragments still matches.
        if buffer
            .windows(6)
            .any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
            && [0x1301, 0x1302, 0x1303].contains(&self.cipher)
        {
            self.enable_xtls = true;
        }
        if self.server_hello.len() >= self.server_hello_expected {
            self.server_hello_done = true;
            self.read_packets_left = 0;
        }
    }
}

/// Whether `data` contains an inner TLS application-data
/// record anywhere, not only at offset 0: the inner TLS stack
/// may coalesce CCS + Finished, or ClientHello + CCS +
/// Finished, into one write, and checking only the first
/// record missed the padding-direct transition.
fn contains_app_data(data: &[u8]) -> bool {
    app_data_span(data).is_some()
}

/// Span (start, end) of the first application-data record in
/// `data`, scanning coalesced records. End is clamped to the
/// buffer when the record is incomplete.
fn app_data_span(data: &[u8]) -> Option<(usize, usize)> {
    let mut pos = 0;
    while pos + 5 <= data.len() {
        let record_type = data[pos];
        if data[pos + 1] != 3 {
            return None;
        }
        let len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if record_type == 23 {
            return Some((pos, (pos + 5 + len).min(data.len())));
        }
        if record_type != 20 && record_type != 21 && record_type != 22 {
            return None;
        }
        pos += 5 + len;
    }
    None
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
pub fn wrap_vless_response(
    stream: BoxStream,
    vision_uuid: Option<[u8; 16]>,
    request_header_len: u64,
) -> BoxStream {
    wrap_vless(stream, vision_uuid, true, request_header_len)
}

/// Server side (sing-vmess vless/server.go): request header
/// already consumed, response header written by the caller;
/// padding data plane in both directions.
pub fn wrap_vless_server(stream: BoxStream, uuid: [u8; 16]) -> BoxStream {
    wrap_vless(stream, Some(uuid), false, 0)
}

fn wrap_vless(
    stream: BoxStream,
    vision_uuid: Option<[u8; 16]>,
    consume_response: bool,
    request_header_len: u64,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(1024 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let filter = Arc::new(Mutex::new(Filter::new()));
    let write_filter = filter.clone();
    let splice = common::current_vision_splice();
    let splice_write = splice.clone();
    tokio::spawn(async move {
        let mut is_padding = vision_uuid.is_some();
        let mut write_uuid = vision_uuid;
        // The TLS bridge ack counts every plaintext byte,
        // including the VLESS request header written before
        // this wrap; starting from 0 made the direct barrier
        // fire up to a header-length early and the direct
        // block tail could be sent raw.
        let mut written_bytes: u64 = request_header_len;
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
                    let (is_tls, is_tls12, enable_xtls, packets_left) = {
                        let mut f = write_filter.lock().unwrap();
                        f.filter_write(data);
                        (
                            f.is_tls,
                            f.is_tls12_or_above,
                            f.enable_xtls,
                            f.packets_left(),
                        )
                    };
                    if let Some(splice) = &splice_write {
                        let f = write_filter.lock().unwrap();
                        splice.set_diag(f.enable_xtls, f.cipher, f.server_hello_done);
                    }
                    // vision.go Write: the first inner
                    // application-data record ends padding —
                    // commandPaddingDirect when XTLS is
                    // enabled (TLS 1.3 ServerHello seen on the
                    // read side), else commandPaddingEnd.
                    // Non-TLS / TLS 1.2 traffic ends padding
                    // once filtering is exhausted. Direct
                    // needs the splice handover; without it
                    // (server side, transports) end padding
                    // inside the outer TLS instead.
                    let is_app_data = contains_app_data(data);
                    let command = if is_tls && is_app_data {
                        if enable_xtls && splice_write.as_ref().is_some_and(|s| s.bridge_armed()) {
                            COMMAND_DIRECT
                        } else {
                            COMMAND_END
                        }
                    } else if !is_tls12 && packets_left <= 1 {
                        COMMAND_END
                    } else {
                        COMMAND_CONTINUE
                    };
                    if command != COMMAND_CONTINUE {
                        if let Some(splice) = &splice_write {
                            splice.set_diag_uplink_command(command);
                        }
                    }
                    // Split a coalesced chunk at the first
                    // application-data record: records before
                    // it (CCS/handshake) go in a continue
                    // block, the app-data record itself in
                    // the direct block, and anything after it
                    // raw once the bridge acks. Putting the
                    // whole chunk in one block either delayed
                    // direct past Finished or padded HEAD.
                    let mut raw_tail: &[u8] = &[];
                    let segments: Vec<(u8, &[u8])> = if command == COMMAND_DIRECT {
                        match app_data_span(data) {
                            Some((start, end)) => {
                                raw_tail = &data[end..];
                                let mut segments = Vec::new();
                                if start > 0 {
                                    segments.push((COMMAND_CONTINUE, &data[..start]));
                                }
                                segments.push((COMMAND_DIRECT, &data[start..end]));
                                segments
                            }
                            None => vec![(command, data)],
                        }
                    } else {
                        vec![(command, data)]
                    };
                    let mut write_failed = false;
                    for (segment_command, segment) in segments {
                        let block =
                            padding_block(write_uuid.as_ref(), segment_command, segment, is_tls);
                        write_uuid = None;
                        if wr.write_all(&block).await.is_err() {
                            write_failed = true;
                            break;
                        }
                        written_bytes += block.len() as u64;
                    }
                    if write_failed {
                        break;
                    }
                    if command == COMMAND_DIRECT {
                        // Barrier: raw bytes may only follow
                        // once the TLS bridge has encrypted and
                        // flushed everything up to the end of
                        // this direct block, or they would
                        // coalesce with it inside the bridge
                        // duplex and be encrypted (or the block
                        // sent raw) — either way the peer's
                        // inner TLS fails to decrypt.
                        let Some(splice) = &splice_write else {
                            break;
                        };
                        let flushed = tokio::time::timeout(
                            std::time::Duration::from_secs(15),
                            splice.wait_write_acked(written_bytes),
                        )
                        .await;
                        if flushed.is_err() {
                            break;
                        }
                        splice.set_raw_write();
                        is_padding = false;
                        if !raw_tail.is_empty() && wr.write_all(raw_tail).await.is_err() {
                            break;
                        }
                    } else if command == COMMAND_END {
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
            // Byte-by-byte with per-byte ack: the TLS bridge
            // hands over one record and waits for its ack, so
            // read_exact on a short first record deadlocked
            // against the bridge waiting to deliver the next.
            let mut head = [0u8; 2];
            for byte in head.iter_mut() {
                if rd.read_exact(std::slice::from_mut(byte)).await.is_err() {
                    let _ = app_wr.shutdown().await;
                    return;
                }
                if let Some(splice) = &splice {
                    splice.ack(1);
                }
            }
            let addons_len = head[1] as usize;
            for _ in 0..addons_len {
                let mut byte = [0u8; 1];
                if rd.read_exact(&mut byte).await.is_err() {
                    let _ = app_wr.shutdown().await;
                    return;
                }
                if let Some(splice) = &splice {
                    splice.ack(1);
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
                        // was empty. Without an armed bridge
                        // (ECH/rustls path) treat as padding-end:
                        // following bytes are still outer TLS.
                        if let Some(splice) = &splice {
                            if splice.bridge_armed() {
                                splice.set_raw_read();
                            }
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
                        f.filter_read(&data);
                        if let Some(splice) = &splice {
                            splice.set_diag(f.enable_xtls, f.cipher, f.server_hello_done);
                        }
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
                        if splice.bridge_armed() {
                            splice.set_raw_read();
                        }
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
        splice.set_bridge_armed();
        let mut stream = common::with_vision_splice(splice.clone(), async move {
            wrap_vless_response(Box::pin(client), Some(uuid), 0)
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
    async fn uplink_ends_padding_on_app_data_without_xtls() {
        let uuid = [3u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut stream = wrap_vless_response(Box::pin(client), Some(uuid), 0);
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
        // No TLS 1.3 ServerHello seen: first application data
        // ends padding inside the outer TLS (vision.go Write).
        assert_eq!(commands, vec![COMMAND_CONTINUE, COMMAND_END]);
    }

    #[test]
    fn filter_reassembles_split_server_hello() {
        // ServerHello split into tiny fragments (cipher and
        // supported_versions straddling fragments) must still
        // enable XTLS; the old first-fragment parse missed it.
        let mut hello = vec![22u8, 3, 3, 0, 0, 2, 0, 0, 0, 3, 3];
        hello.resize(43, 0);
        hello.push(0); // session id len 0
        hello.extend_from_slice(&[0x13, 0x02]); // cipher
        hello.push(0);
        hello.extend_from_slice(&6u16.to_be_bytes());
        hello.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let record_len = (hello.len() - 5) as u16;
        hello[3..5].copy_from_slice(&record_len.to_be_bytes());
        let mut filter = Filter::new();
        for chunk in hello.chunks(7) {
            filter.filter_read(chunk);
        }
        assert!(filter.enable_xtls, "split ServerHello must enable xtls");
        assert_eq!(filter.cipher, 0x1302);
        assert!(filter.server_hello_done);
    }

    #[test]
    fn contains_app_data_scans_coalesced_records() {
        // CCS + application-data coalesced in one write.
        let data = [20u8, 3, 3, 0, 1, 1, 23, 3, 3, 0, 4, 1, 2, 3, 4];
        assert!(contains_app_data(&data));
        let hello_only = [22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        assert!(!contains_app_data(&hello_only));
    }

    #[tokio::test]
    async fn uplink_direct_block_then_raw_after_ack() {
        let uuid = [7u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let splice = common::VisionSplice::new();
        splice.set_bridge_armed();
        let mut stream = common::with_vision_splice(splice.clone(), async move {
            wrap_vless_response(Box::pin(client), Some(uuid), 50)
        })
        .await;
        // ServerHello (TLS 1.3, cipher 0x1301, supported_versions
        // 0304) inside a continue block: enables XTLS.
        let mut hello = vec![22u8, 3, 3, 0, 0, 2, 0, 0, 0, 3, 3];
        hello.resize(43, 0); // random
        hello.push(32); // session id len (echoed)
        hello.resize(43 + 1 + 32, 0);
        hello.extend_from_slice(&[0x13, 0x01]); // cipher
        hello.push(0); // compression
        hello.extend_from_slice(&6u16.to_be_bytes()); // ext len
        hello.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let record_len = (hello.len() - 5) as u16;
        hello[3..5].copy_from_slice(&record_len.to_be_bytes());
        let hs_len = (hello.len() - 9) as u32;
        hello[6..9].copy_from_slice(&hs_len.to_be_bytes()[1..]);
        let mut wire = vec![0u8, 0];
        wire.extend_from_slice(&uuid);
        wire.push(COMMAND_CONTINUE);
        wire.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(&hello);
        server.write_all(&wire).await.unwrap();
        let mut got = vec![0u8; hello.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, hello);
        // Coalesced CCS + Finished(app-data) + HEAD tail in one
        // write: continue block for CCS, direct block for the
        // app-data record only, tail raw after the bridge ack.
        // The ack must also cover the 50-byte VLESS request
        // header written before the wrap.
        let app_data = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
        let mut coalesced = vec![20u8, 3, 3, 0, 1, 1];
        coalesced.extend_from_slice(&app_data);
        coalesced.extend_from_slice(b"raw-uplink");
        stream.write_all(&coalesced).await.unwrap();
        let mut head = [0u8; 21];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(&head[..16], &uuid);
        assert_eq!(head[16], COMMAND_CONTINUE);
        let ccs_content = u16::from_be_bytes([head[17], head[18]]) as usize;
        let ccs_padding = u16::from_be_bytes([head[19], head[20]]) as usize;
        assert_eq!(ccs_content, 6);
        let mut ccs_rest = vec![0u8; ccs_content + ccs_padding];
        server.read_exact(&mut ccs_rest).await.unwrap();
        let mut direct_head = [0u8; 5];
        server.read_exact(&mut direct_head).await.unwrap();
        assert_eq!(direct_head[0], COMMAND_DIRECT);
        let content = u16::from_be_bytes([direct_head[1], direct_head[2]]) as usize;
        let padding = u16::from_be_bytes([direct_head[3], direct_head[4]]) as usize;
        assert_eq!(content, app_data.len());
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest[..content], &app_data);
        let blocks = (21 + ccs_content + ccs_padding + 5 + content + padding) as u64;
        splice.ack_write(blocks);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !splice.raw_write(),
            "ack without request header must not flip raw"
        );
        splice.ack_write(50);
        let mut raw = [0u8; 10];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-uplink");
        assert!(splice.raw_write());
    }
}
