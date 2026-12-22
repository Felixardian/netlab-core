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
//! its own direct block for the first chunk that *starts*
//! with an inner application-data record when XTLS is
//! enabled (TLS 1.3 ServerHello seen), exactly like
//! vision.go Write (`tlsApplicationDataStart` at offset 0
//! of a reshaped buffer). A coalesced CCS+Finished chunk
//! therefore stays padding-continue and the following HEAD
//! record travels inside the direct block; scanning inside
//! the chunk and directing on Finished instead put HEAD on
//! the wire as raw bytes immediately behind the direct
//! record, where a detour coalescing the two (or the
//! server's TLS read-ahead into rawInput) races the
//! server's splice switch and the inner TLS fails to
//! decrypt at HEAD (urltest phase=head class=tls-decrypt,
//! diag xtls=true uplink_cmd=2 raw_read=raw_write=true).
//! After the direct block the write side waits for the TLS
//! bridge to ack the encrypted flush, sleeps 5ms like
//! vision.go does before raw tail buffers, and only then
//! flags raw write. Without XTLS (TLS 1.2 or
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
        let record_len = ((buffer[3] as usize) << 8) | buffer[4] as usize;
        // TLSPlaintext fragment cap is 2^14 (RFC 8446
        // §5.1); a larger claimed ServerHello record is
        // not a legal handshake record. Stop detection
        // instead of accumulating up to 64KiB on a
        // peer-controlled length, and never enable XTLS
        // from it.
        if record_len > 16_384 {
            self.server_hello_done = true;
            self.read_packets_left = 0;
            return;
        }
        self.server_hello_expected = record_len + 5;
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

/// vision.go Write: a reshaped buffer ends padding only
/// when it *starts* with an inner TLS application-data
/// record (`tlsApplicationDataStart` = 17 03 03, len > 6).
/// Records coalesced behind CCS/handshake stay in a
/// continue block; the next chunk starting with
/// application data (typically the first HEAD) is the
/// direct block. Scanning for application data anywhere
/// in the chunk directed on the handshake Finished and
/// sent HEAD raw behind the direct record, racing the
/// server's splice switch (see module docs).
/// Diag head classification: record type + fragment length
/// from the first bytes when they form a TLS record header,
/// else the first byte only. Never payload.
fn diag_head(data: &[u8]) -> String {
    if data.len() >= 5 && (20..=23).contains(&data[0]) && data[1] == 3 {
        format!("rec{}:{}", data[0], u16::from_be_bytes([data[3], data[4]]))
    } else if data.is_empty() {
        "empty".to_string()
    } else {
        format!("byte{}", data[0])
    }
}

fn starts_app_data(data: &[u8]) -> bool {
    data.len() > 6 && data[..3] == [23, 3, 3]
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
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub fn wrap_vless_server(stream: BoxStream, uuid: [u8; 16]) -> BoxStream {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    common::preserve_raw_fd(wrap_vless_server_inner(stream, uuid), underlay_fd)
}

fn wrap_vless_server_inner(stream: BoxStream, uuid: [u8; 16]) -> BoxStream {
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
    common::spawn_scoped(async move {
        let mut is_padding = vision_uuid.is_some();
        let mut write_uuid = vision_uuid;
        // The TLS bridge ack counts every plaintext byte,
        // including the VLESS request header written before
        // this wrap; starting from 0 made the direct barrier
        // fire up to a header-length early and the direct
        // block tail could be sent raw.
        let mut written_bytes: u64 = request_header_len;
        let mut buf = [0u8; CHUNK];
        // A TLS application-data record header split
        // across app writes (e.g. [23, 3] then [3, ...])
        // would never satisfy starts_app_data at chunk
        // offset 0 and padding would never end/direct.
        // Hold a short prefix of 17 03 03 and merge it
        // with the next chunk before deciding.
        let mut pending_prefix: Vec<u8> = Vec::new();
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    if let Some(splice) = &splice_write {
                        splice.diag_write_event(format!("eof pending={}", pending_prefix.len()));
                    }
                    if is_padding && !pending_prefix.is_empty() {
                        let block = padding_block(
                            write_uuid.as_ref(),
                            COMMAND_CONTINUE,
                            &pending_prefix,
                            true,
                        );
                        if let Some(splice) = &splice_write {
                            splice.diag_up_block(
                                COMMAND_CONTINUE,
                                pending_prefix.len(),
                                block.len()
                                    - pending_prefix.len()
                                    - 5
                                    - if write_uuid.is_some() { 16 } else { 0 },
                            );
                        }
                        let _ = wr.write_all(&block).await;
                    }
                    break;
                }
                Ok(n) => {
                    let mut data: Vec<u8> = if pending_prefix.is_empty() {
                        buf[..n].to_vec()
                    } else {
                        let mut owned = std::mem::take(&mut pending_prefix);
                        owned.extend_from_slice(&buf[..n]);
                        owned
                    };
                    if let Some(splice) = &splice_write {
                        splice.diag_write_event(format!(
                            "read n={} head={} pending={}",
                            n,
                            diag_head(&data),
                            data.len() - n
                        ));
                    }
                    if is_padding
                        && data.len() <= 6
                        && [23u8, 3, 3].starts_with(&data[..data.len().min(3)])
                        && write_filter.lock().unwrap().is_tls
                    {
                        if let Some(splice) = &splice_write {
                            splice.diag_write_event(format!("hold-prefix len={}", data.len()));
                        }
                        pending_prefix = data.to_vec();
                        continue;
                    }
                    // Inner rustls flushes the fake CCS alone
                    // (after ServerHello, before the server
                    // flight completes), so Finished arrives
                    // as its own chunk and would become the
                    // direct block, leaving HEAD raw behind
                    // it. Hold a lone CCS and merge it with
                    // the next chunk: CCS+Finished stays a
                    // continue block and direct lands on HEAD,
                    // deterministically, like Go TLS write
                    // batching. CCS alone carries no data the
                    // peer waits on.
                    if is_padding
                        && data == [20u8, 3, 3, 0, 1, 1]
                        && write_filter.lock().unwrap().is_tls
                    {
                        if let Some(splice) = &splice_write {
                            splice.diag_write_event("hold-ccs".to_string());
                        }
                        pending_prefix = data;
                        continue;
                    }
                    if !is_padding {
                        if wr.write_all(&data).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let (is_tls, is_tls12, enable_xtls, packets_left) = {
                        let mut f = write_filter.lock().unwrap();
                        f.filter_write(&data);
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
                    let is_app_data = starts_app_data(&data);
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
                    if let Some(splice) = &splice_write {
                        splice.diag_write_event(format!(
                            "cmd={command} len={} head={} tls={is_tls} tls12={is_tls12} xtls={enable_xtls} left={packets_left} app={is_app_data} armed={}",
                            data.len(),
                            diag_head(&data),
                            splice.bridge_armed()
                        ));
                    }
                    // Every block, continue included: the diag
                    // default is `none`, so uplink_cmd=0 now
                    // unambiguously means the last uplink block
                    // was continue (e.g. CCS+Finished+HEAD
                    // coalesced), not "nothing sent yet".
                    if let Some(splice) = &splice_write {
                        splice.set_diag_uplink_command(command);
                    }
                    // vision.go Write: the whole reshaped
                    // buffer goes in one padding block. A
                    // direct block therefore carries the
                    // complete first application-data chunk
                    // (e.g. HEAD, possibly coalesced with
                    // following records) and no raw tail
                    // follows it in the same write; raw bytes
                    // only start with the next chunk, after
                    // the barrier below.
                    //
                    // Probe-shaped traffic breaks that shape:
                    // the inner TLS Finished record alone is
                    // the first application-data chunk, and
                    // the HEAD record is already queued behind
                    // it. Sending Finished as the direct block
                    // puts HEAD on the wire raw 5ms later; a
                    // detour front proxy / cellular uplink
                    // that buffers longer than the pause then
                    // coalesces direct record + raw HEAD into
                    // one segment, and the server's TLS
                    // read-ahead strands the raw record across
                    // its splice switch (device: urltest
                    // phase=head tls-decrypt en masse via
                    // detour, real traffic fine). Merge any
                    // chunk that arrives within a short window
                    // into the direct block itself, so no raw
                    // bytes follow it until the peer answers.
                    // Only for a small first chunk (Finished-
                    // sized); a large first write goes direct
                    // immediately.
                    if command == COMMAND_DIRECT && data.len() < 512 {
                        let deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_millis(20);
                        let mut more = [0u8; CHUNK];
                        let want = (CHUNK - data.len()).min(more.len());
                        if let Ok(Ok(m)) =
                            tokio::time::timeout_at(deadline, app_rd.read(&mut more[..want])).await
                        {
                            // One merged record is enough: the
                            // queued HEAD is in.
                            if let Some(splice) = &splice_write {
                                splice.diag_write_event(format!(
                                    "direct-merge +{m} total={}",
                                    data.len() + m
                                ));
                            }
                            data.extend_from_slice(&more[..m]);
                        }
                    }
                    let block = padding_block(write_uuid.as_ref(), command, &data, is_tls);
                    if let Some(splice) = &splice_write {
                        splice.diag_up_block(
                            command,
                            data.len(),
                            block.len()
                                - data.len()
                                - 5
                                - if write_uuid.is_some() { 16 } else { 0 },
                        );
                    }
                    write_uuid = None;
                    if wr.write_all(&block).await.is_err() {
                        break;
                    }
                    written_bytes += block.len() as u64;
                    if command == COMMAND_DIRECT {
                        // Barrier: raw bytes may only follow
                        // once the TLS bridge has encrypted and
                        // flushed everything up to the end of
                        // this direct block, or they would
                        // coalesce with it inside the bridge
                        // duplex and be encrypted (or the block
                        // sent raw) — either way the peer's
                        // inner TLS fails to decrypt. The 5ms
                        // pause mirrors vision.go's sleep
                        // before raw tail buffers: it gives
                        // the server a window to parse the
                        // direct block and switch its reader
                        // to raw/splice before raw bytes
                        // arrive coalesced behind the direct
                        // record (detour copy tasks and Nagle
                        // otherwise merge the two, and the
                        // server's TLS read-ahead can strand
                        // the raw record in rawInput across
                        // the splice switch).
                        let Some(splice) = &splice_write else {
                            break;
                        };
                        let barrier_start = tokio::time::Instant::now();
                        let flushed = tokio::time::timeout(
                            std::time::Duration::from_secs(15),
                            splice.wait_write_acked(written_bytes),
                        )
                        .await;
                        splice.diag_write_event(format!(
                            "barrier ack_wait_ms={} target={written_bytes} ok={}",
                            barrier_start.elapsed().as_millis(),
                            flushed.is_ok()
                        ));
                        if flushed.is_err() {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        splice.set_raw_write();
                        is_padding = false;
                    } else if command == COMMAND_END {
                        is_padding = false;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    common::spawn_scoped(async move {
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
                        if let Some(splice) = &splice {
                            splice.diag_fed(&chunk[..n]);
                        }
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
                    if let Some(splice) = &splice {
                        splice.diag_fed(&pending);
                    }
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
                    if let Some(splice) = &splice {
                        splice.diag_down_block(
                            current_command,
                            remaining_content as u16,
                            remaining_padding as u16,
                        );
                    }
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
                    if let Some(splice) = &splice {
                        splice.diag_fed(&data);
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
                        if let Some(splice) = &splice {
                            splice.diag_fed(&data);
                        }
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
                        if let Some(splice) = &splice {
                            splice.diag_fed(&data);
                        }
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
    fn starts_app_data_only_at_chunk_offset_zero() {
        // vision.go Write: only a buffer starting with
        // 17 03 03 ends padding. CCS + Finished coalesced
        // in one chunk stays continue, so the following
        // HEAD record travels inside the direct block
        // instead of raw behind a direct-on-Finished block.
        let ccs_finished = [20u8, 3, 3, 0, 1, 1, 23, 3, 3, 0, 4, 1, 2, 3, 4];
        assert!(!starts_app_data(&ccs_finished));
        let head = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
        assert!(starts_app_data(&head));
        let hello_only = [22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        assert!(!starts_app_data(&hello_only));
        // len > 6 required (vision.go buffer.Len() > 6).
        assert!(!starts_app_data(&[23u8, 3, 3, 0, 1, 1]));
    }

    #[tokio::test]
    async fn downlink_direct_fragmented_and_coalesced_raw() {
        // Server direct downlink under detour-style
        // segmentation: the direct block arrives in tiny
        // fragments, and in a second connection coalesced
        // with the raw bytes that follow it in one chunk
        // (pending bytes already decrypted with the block).
        // Both must deliver the exact inner byte stream and
        // flag raw_read only at the direct boundary.
        for fragment in [true, false] {
            let uuid = [11u8; 16];
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            let splice = common::VisionSplice::new();
            splice.set_bridge_armed();
            let mut stream = common::with_vision_splice(splice.clone(), async move {
                wrap_vless_response(Box::pin(client), Some(uuid), 0)
            })
            .await;
            let mut wire = vec![0u8, 0];
            wire.extend_from_slice(&uuid);
            // continue block: "hello-"
            wire.push(COMMAND_CONTINUE);
            wire.extend_from_slice(&6u16.to_be_bytes());
            wire.extend_from_slice(&4u16.to_be_bytes());
            wire.extend_from_slice(b"hello-");
            wire.extend_from_slice(&[0u8; 4]);
            // direct block: "inner" + padding, then raw tail
            wire.push(COMMAND_DIRECT);
            wire.extend_from_slice(&5u16.to_be_bytes());
            wire.extend_from_slice(&3u16.to_be_bytes());
            wire.extend_from_slice(b"inner");
            wire.extend_from_slice(&[0u8; 3]);
            wire.extend_from_slice(b"raw-after-direct");
            if fragment {
                for piece in wire.chunks(3) {
                    server.write_all(piece).await.unwrap();
                    tokio::task::yield_now().await;
                }
            } else {
                server.write_all(&wire).await.unwrap();
            }
            let mut got = vec![0u8; 6 + 5 + 16];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello-innerraw-after-direct");
            assert!(splice.raw_read(), "fragment={fragment}");
        }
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
        // Coalesced CCS + Finished + HEAD in one write
        // (inner TLS flight + first request, detour-style
        // coalescing): vision.go Write keeps the whole
        // chunk in ONE continue block because it does not
        // start with application data. Directing on the
        // Finished inside it sent HEAD raw behind the
        // direct record and raced the server splice.
        let finished = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
        let head = [23u8, 3, 3, 0, 4, 5, 6, 7, 8];
        let mut coalesced = vec![20u8, 3, 3, 0, 1, 1];
        coalesced.extend_from_slice(&finished);
        coalesced.extend_from_slice(&head);
        stream.write_all(&coalesced).await.unwrap();
        let mut block_head = [0u8; 21];
        server.read_exact(&mut block_head).await.unwrap();
        assert_eq!(&block_head[..16], &uuid);
        assert_eq!(block_head[16], COMMAND_CONTINUE);
        let content = u16::from_be_bytes([block_head[17], block_head[18]]) as usize;
        let padding = u16::from_be_bytes([block_head[19], block_head[20]]) as usize;
        assert_eq!(content, coalesced.len());
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest[..content], &coalesced[..]);
        assert!(!splice.raw_write(), "continue chunk must not flip raw");
        let mut written = (21 + content + padding) as u64;
        // Next chunk starts with application data: the
        // whole chunk travels inside the direct block.
        stream.write_all(&head).await.unwrap();
        let mut direct_head = [0u8; 5];
        server.read_exact(&mut direct_head).await.unwrap();
        assert_eq!(direct_head[0], COMMAND_DIRECT);
        let content = u16::from_be_bytes([direct_head[1], direct_head[2]]) as usize;
        let padding = u16::from_be_bytes([direct_head[3], direct_head[4]]) as usize;
        assert_eq!(content, head.len());
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest[..content], &head);
        written += (5 + content + padding) as u64;
        // The ack must also cover the 50-byte VLESS request
        // header written before the wrap.
        splice.ack_write(written);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !splice.raw_write(),
            "ack without request header must not flip raw"
        );
        splice.ack_write(50);
        // Raw only after the ack barrier + 5ms pause.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(splice.raw_write());
        stream.write_all(b"raw-uplink").await.unwrap();
        let mut raw = [0u8; 10];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-uplink");
    }

    #[tokio::test]
    async fn uplink_direct_merges_queued_head_record() {
        // Probe shape: inner Finished record alone is the
        // first application-data chunk, HEAD record queued
        // right behind it. The direct block must carry
        // both; HEAD raw behind the direct record races a
        // detour front that coalesces the two into one
        // segment at the server splice switch.
        let uuid = [13u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let splice = common::VisionSplice::new();
        splice.set_bridge_armed();
        let mut stream = common::with_vision_splice(splice.clone(), async move {
            wrap_vless_response(Box::pin(client), Some(uuid), 0)
        })
        .await;
        let mut hello = vec![22u8, 3, 3, 0, 0, 2, 0, 0, 0, 3, 3];
        hello.resize(43, 0);
        hello.push(32);
        hello.resize(43 + 1 + 32, 0);
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(0);
        hello.extend_from_slice(&6u16.to_be_bytes());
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
        // ClientHello uplink (continue), then Finished and
        // HEAD as separate writes back to back.
        let mut client_hello = vec![22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        client_hello.resize(64, 0);
        stream.write_all(&client_hello).await.unwrap();
        // First block: ClientHello continue. Read it before
        // writing more, so the write task cannot coalesce
        // all three writes into one chunk (then no direct
        // block ever follows and this test hangs).
        let mut block_head = [0u8; 21];
        server.read_exact(&mut block_head).await.unwrap();
        assert_eq!(block_head[16], COMMAND_CONTINUE);
        let content = u16::from_be_bytes([block_head[17], block_head[18]]) as usize;
        let padding = u16::from_be_bytes([block_head[19], block_head[20]]) as usize;
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        let finished = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
        let head = [23u8, 3, 3, 0, 4, 5, 6, 7, 8];
        stream.write_all(&finished).await.unwrap();
        // Let the write task pick up Finished alone, then
        // queue HEAD inside its 20ms merge window.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        stream.write_all(&head).await.unwrap();
        // Second block: direct carrying Finished+HEAD merged.
        let mut direct_head = [0u8; 5];
        server.read_exact(&mut direct_head).await.unwrap();
        assert_eq!(direct_head[0], COMMAND_DIRECT);
        let content = u16::from_be_bytes([direct_head[1], direct_head[2]]) as usize;
        let padding = u16::from_be_bytes([direct_head[3], direct_head[4]]) as usize;
        assert_eq!(
            content,
            finished.len() + head.len(),
            "queued HEAD must merge into the direct block"
        );
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest[..finished.len()], &finished);
        assert_eq!(&rest[finished.len()..content], &head);
    }

    #[tokio::test]
    async fn uplink_lone_ccs_merges_with_finished() {
        // Inner rustls flushes fake CCS alone, then
        // Finished, then HEAD, each its own chunk. Lone
        // CCS is held and merged with Finished (continue),
        // so direct lands on HEAD instead of Finished.
        let uuid = [17u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let splice = common::VisionSplice::new();
        splice.set_bridge_armed();
        let mut stream = common::with_vision_splice(splice.clone(), async move {
            wrap_vless_response(Box::pin(client), Some(uuid), 0)
        })
        .await;
        let mut hello = vec![22u8, 3, 3, 0, 0, 2, 0, 0, 0, 3, 3];
        hello.resize(43, 0);
        hello.push(32);
        hello.resize(43 + 1 + 32, 0);
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(0);
        hello.extend_from_slice(&6u16.to_be_bytes());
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
        let mut client_hello = vec![22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        client_hello.resize(64, 0);
        stream.write_all(&client_hello).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        stream.write_all(&[20u8, 3, 3, 0, 1, 1]).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let finished = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
        let head = [23u8, 3, 3, 0, 4, 5, 6, 7, 8];
        stream.write_all(&finished).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        stream.write_all(&head).await.unwrap();
        // Block 1: ClientHello continue (uuid-prefixed).
        let mut block_head = [0u8; 21];
        server.read_exact(&mut block_head).await.unwrap();
        assert_eq!(block_head[16], COMMAND_CONTINUE);
        let content = u16::from_be_bytes([block_head[17], block_head[18]]) as usize;
        let padding = u16::from_be_bytes([block_head[19], block_head[20]]) as usize;
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        // Block 2: CCS+Finished merged continue.
        let mut head2 = [0u8; 5];
        server.read_exact(&mut head2).await.unwrap();
        assert_eq!(
            head2[0], COMMAND_CONTINUE,
            "CCS+Finished must stay continue"
        );
        let content = u16::from_be_bytes([head2[1], head2[2]]) as usize;
        let padding = u16::from_be_bytes([head2[3], head2[4]]) as usize;
        assert_eq!(content, 6 + finished.len());
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest[..6], &[20u8, 3, 3, 0, 1, 1]);
        assert_eq!(&rest[6..content], &finished);
        // Block 3: direct carrying HEAD.
        let mut head3 = [0u8; 5];
        server.read_exact(&mut head3).await.unwrap();
        assert_eq!(head3[0], COMMAND_DIRECT);
        let content = u16::from_be_bytes([head3[1], head3[2]]) as usize;
        let padding = u16::from_be_bytes([head3[3], head3[4]]) as usize;
        assert_eq!(content, head.len());
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest[..content], &head);
    }

    #[test]
    fn oversized_server_hello_record_never_enables_xtls() {
        // Claimed record length above the TLSPlaintext
        // 2^14 cap: detection stops, nothing accumulates,
        // XTLS stays off even with a TLS 1.3 cipher and
        // supported_versions present in the fragment.
        let mut hello = vec![22u8, 3, 3, 0xff, 0xff, 2, 0, 0, 0, 3, 3];
        hello.resize(43, 0);
        hello.push(0);
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(0);
        hello.extend_from_slice(&6u16.to_be_bytes());
        hello.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut filter = Filter::new();
        filter.filter_read(&hello);
        assert!(!filter.enable_xtls);
        assert!(filter.server_hello_done);
        assert!(filter.server_hello.is_empty());
        assert_eq!(filter.server_hello_expected, 0);
    }

    #[tokio::test]
    async fn uplink_split_app_data_header_and_merged_records() {
        // Record header split across writes ([23,3] then
        // the rest) must still end padding; two app-data
        // records merged in one write travel in one
        // end block. No XTLS: command is END.
        for split in [true, false] {
            let uuid = [5u8; 16];
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            let mut stream = wrap_vless_response(Box::pin(client), Some(uuid), 0);
            let mut hello = vec![22u8, 3, 1, 0, 4, 1, 0, 0, 0];
            hello.resize(64, 0);
            stream.write_all(&hello).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let record = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
            let expected_content: Vec<u8> = if split {
                stream.write_all(&record[..2]).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                stream.write_all(&record[2..]).await.unwrap();
                record.to_vec()
            } else {
                let mut two = record.to_vec();
                two.extend_from_slice(&record);
                stream.write_all(&two).await.unwrap();
                two
            };
            // Parse blocks until END.
            let mut wire = vec![0u8; 8192];
            let mut filled = 0;
            let mut blocks: Vec<(u8, Vec<u8>)> = Vec::new();
            while blocks.last().map(|(c, _)| *c) != Some(COMMAND_END) {
                let n = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    server.read(&mut wire[filled..]),
                )
                .await
                .expect("padding must end")
                .unwrap();
                assert!(n > 0);
                filled += n;
                blocks.clear();
                let mut pos = 16;
                while pos + 5 <= filled {
                    let command = wire[pos];
                    let content = u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]) as usize;
                    let padding = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
                    if pos + 5 + content + padding > filled {
                        break;
                    }
                    blocks.push((command, wire[pos + 5..pos + 5 + content].to_vec()));
                    pos += 5 + content + padding;
                }
            }
            assert_eq!(blocks.len(), 2, "split={split}");
            assert_eq!(blocks[0].0, COMMAND_CONTINUE);
            assert_eq!(blocks[1].0, COMMAND_END);
            assert_eq!(blocks[1].1, expected_content, "split={split}");
        }
    }
}
