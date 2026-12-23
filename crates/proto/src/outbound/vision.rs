//! XTLS Vision padding data plane (sing-vmess `vless/vision.go`,
//! `vless/client.go` prepareConn, `vless/protocol.go` response).
//!
//! Padding format: first block prefixed with the user UUID, then
//! blocks of [command u8][content len u16 BE][padding len u16 BE]
//! [content][padding]. Commands: 0 continue, 1 padding-end,
//! 2 padding-direct. Read and write share one filter budget of 8
//! packets (`numberOfPacketToFilter`) for inner TLS detection
//! (ClientHello / ServerHello, TLS 1.3 supported versions),
//! exactly like filterTLS; padding length: content < 900 and
//! inner TLS -> pad to 900+rand(500), else rand(256).
//!
//! Write shape follows vision.go Write per buffer, with no
//! holding or merging across writes: a lone CCS record is a
//! padding-continue block, the first buffer that *starts* with
//! an inner application-data record (`tlsApplicationDataStart`
//! at offset 0, `Len() > 6`) becomes the padding-direct block
//! when XTLS is enabled (TLS 1.3 ServerHello seen) — in the
//! usual flight that is the Finished record — and every
//! following byte (e.g. the first HEAD record) is raw outside
//! the outer TLS. A buffer of <= 6 bytes, including a split
//! application-data header, never ends padding. Without XTLS
//! (TLS 1.2 or non-TLS) that first application-data buffer
//! instead sends commandPaddingEnd and writing continues
//! unpadded inside the outer TLS, as vision.go does.
//!
//! Splice coordination: the TLS record layer and this padding
//! layer coordinate through `common::VisionSplice`
//! (record-at-a-time handover + ack, principle after clash-rs
//! SplicableTlsStream, implemented independently): the read
//! side acks every plaintext chunk it parses and flags raw
//! mode on the server's direct block; the write side, after
//! the direct block, waits for the TLS bridge to ack the
//! encrypted flush before flagging raw write. vision.go
//! sleeps 5ms only when the same Write call still has raw
//! tail buffers after the direct block; the async equivalent
//! used here is: tail bytes already queued on the app side
//! when the ack barrier completes are that tail (sleep 5ms,
//! then send them raw), while data arriving later is a new
//! write and goes raw immediately, like vision.go's
//! directWrite path.
//!
//! Known deviations kept for a later batch: filterTLS parses
//! a reassembled ServerHello instead of only the first block,
//! content is chunked at 8192 bytes instead of reshapeBuffer,
//! and the write path is an async task instead of vision.go's
//! synchronous Write. Diagnostics/limits (honk A6, principle
//! only): every padding frame is hard-capped at 8192 bytes of
//! content and 8192 bytes of padding — the write side splits
//! longer buffers into capped frames (terminal command on the
//! last frame only), the read side rejects an over-cap frame
//! and counts it on the splice diag instead of trusting the
//! peer's u16 lengths; an inner HelloRetryRequest (RFC 8446
//! magic random) is classified apart from the real
//! ServerHello and never enables XTLS by itself.

use common::BoxStream;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const COMMAND_CONTINUE: u8 = 0;
const COMMAND_DIRECT: u8 = 2;
const COMMAND_END: u8 = 1;
/// Hard cap for one padding frame's content (and, on the
/// read side, its padding): official buffers are reshaped
/// to this size, so a peer declaring more is not speaking
/// Vision framing.
const MAX_FRAME_CONTENT: usize = 8192;
const MAX_FRAME_PADDING: usize = 8192;
const CHUNK: usize = MAX_FRAME_CONTENT;

/// RFC 8446 §4.1.3 HelloRetryRequest magic random: a
/// ServerHello-shaped message carrying it is an HRR, not
/// the final ServerHello.
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Classification of the inner ServerHello-shaped record
/// currently being reassembled by [`Filter`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum ServerHelloKind {
    #[default]
    Unknown,
    HelloRetryRequest,
    ServerHello,
}

#[derive(Default)]
struct Filter {
    /// vision.go `numberOfPacketToFilter`: one budget of 8
    /// shared by both directions; every filtered read or
    /// write buffer decrements it, and completing the
    /// ServerHello (TLS 1.2 or 1.3) zeroes it.
    packets_left: i32,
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
    /// HRR vs real ServerHello for the record being
    /// reassembled (Unknown until the random has arrived).
    server_hello_kind: ServerHelloKind,
    /// Completed inner HelloRetryRequests seen.
    hrr_count: u32,
}

impl Filter {
    fn new() -> Self {
        Self {
            packets_left: 8,
            ..Default::default()
        }
    }

    fn packets_left(&self) -> i32 {
        self.packets_left
    }

    /// vision.go filterTLS, write direction (ClientHello).
    fn filter_write(&mut self, buffer: &[u8]) {
        if self.packets_left <= 0 {
            return;
        }
        self.packets_left -= 1;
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
    /// the packet budget ran out on earlier fragments. An
    /// HRR completing mid-buffer does not consume the rest
    /// of the buffer: the real ServerHello may be coalesced
    /// right behind it and must still be classified.
    fn filter_read(&mut self, buffer: &[u8]) {
        // Shared budget: every read buffer counts, like
        // filterTLS over the unPadding buffers. Reassembly
        // of an in-progress ServerHello continues even if
        // the budget runs out mid-record (deviation kept
        // for the filterTLS first-block batch).
        let filtering = self.packets_left > 0;
        if filtering {
            self.packets_left -= 1;
        }
        let mut rest = buffer;
        loop {
            if self.server_hello_expected > 0 && !self.server_hello_done {
                let want = self.server_hello_expected - self.server_hello.len();
                let take = want.min(rest.len());
                self.server_hello.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
                let hrr_before = self.hrr_count;
                self.parse_server_hello();
                // HRR just completed and bytes remain: keep
                // classifying them (real ServerHello next).
                if self.hrr_count > hrr_before && !rest.is_empty() {
                    continue;
                }
                return;
            }
            if self.server_hello_done {
                return;
            }
            let is_server_hello =
                rest.len() > 6 && rest[0] == 22 && rest[1] == 3 && rest[2] == 3 && rest[5] == 2;
            if !is_server_hello {
                if filtering && rest.len() > 6 && rest[0] == 22 && rest[1] == 3 {
                    self.is_tls = true;
                }
                return;
            }
            self.is_tls = true;
            self.is_tls12_or_above = true;
            let record_len = ((rest[3] as usize) << 8) | rest[4] as usize;
            // TLSPlaintext fragment cap is 2^14 (RFC 8446
            // §5.1); a larger claimed ServerHello record is
            // not a legal handshake record. Stop detection
            // instead of accumulating up to 64KiB on a
            // peer-controlled length, and never enable XTLS
            // from it.
            if record_len > 16_384 {
                self.server_hello_done = true;
                self.packets_left = 0;
                return;
            }
            self.server_hello_expected = record_len + 5;
            self.server_hello_kind = ServerHelloKind::Unknown;
            // Loop back into the reassembly branch above so
            // a coalesced HRR + ServerHello is handled by
            // the same completion path.
        }
    }

    fn parse_server_hello(&mut self) {
        // Classify HRR vs real ServerHello as soon as the
        // random is in: record header (5) + handshake type
        // and length (4) + legacy version (2) puts it at
        // offset 11. An HRR carries supported_versions and
        // a TLS 1.3 cipher too, so without this it would
        // enable XTLS and zero the filter budget before the
        // real ServerHello ever arrived.
        if self.server_hello_kind == ServerHelloKind::Unknown && self.server_hello.len() >= 43 {
            self.server_hello_kind = if self.server_hello[11..43] == HRR_RANDOM {
                ServerHelloKind::HelloRetryRequest
            } else {
                ServerHelloKind::ServerHello
            };
        }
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
        // fragments still matches. Cipher set is official
        // tls13CipherSuiteDic minus TLS_AES_128_CCM_8_SHA256
        // (0x1305), which vision.go explicitly excludes.
        if self.server_hello_kind == ServerHelloKind::ServerHello
            && buffer
                .windows(6)
                .any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
            && [0x1301, 0x1302, 0x1303, 0x1304].contains(&self.cipher)
        {
            self.enable_xtls = true;
        }
        if self.server_hello_expected > 0 && self.server_hello.len() >= self.server_hello_expected {
            if self.server_hello_kind == ServerHelloKind::HelloRetryRequest {
                // Not the final ServerHello: count it, drop
                // the reassembled record and the HRR cipher
                // (the real ServerHello may select another),
                // and keep filtering — the packet budget is
                // not zeroed by an HRR.
                self.hrr_count += 1;
                self.server_hello.clear();
                self.server_hello_expected = 0;
                self.server_hello_kind = ServerHelloKind::Unknown;
                self.cipher = 0;
            } else {
                self.server_hello_done = true;
                self.packets_left = 0;
            }
        }
    }
}

/// vision.go Write: a buffer ends padding only when it
/// *starts* with an inner TLS application-data record
/// (`tlsApplicationDataStart` = 17 03 03, `Len() > 6`).
/// A lone CCS buffer and a <= 6 byte application-data
/// prefix therefore stay padding-continue; the Finished
/// record is normally the direct block and the following
/// HEAD record is raw.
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

/// Validate one inbound padding frame header against the
/// 8192 hard cap. `Err` carries the diagnostic class:
/// `oversized-frame` for a content/padding length over the
/// cap, `invalid-command` for a command byte outside
/// continue/end/direct.
fn validate_frame_header(
    command: u8,
    content_len: usize,
    padding_len: usize,
) -> Result<(), &'static str> {
    if command > COMMAND_DIRECT {
        return Err("invalid-command");
    }
    if content_len > MAX_FRAME_CONTENT || padding_len > MAX_FRAME_PADDING {
        return Err("oversized-frame");
    }
    Ok(())
}

fn padding_block(uuid: Option<&[u8; 16]>, command: u8, content: &[u8], is_tls: bool) -> Vec<u8> {
    // Hard cap, last line of defence: a single frame never
    // carries more than MAX_FRAME_CONTENT bytes (callers
    // split via padding_blocks, so this truncation only
    // fires on a caller bug — never a silent u16 wrap).
    let content = &content[..content.len().min(MAX_FRAME_CONTENT)];
    let rand = tls::tls13::rand_bytes(2);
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

/// Split one write buffer into capped padding frames:
/// content over the 8192 hard cap travels as continue
/// frames and only the last frame carries the terminal
/// command (end/direct), so splitting never ends padding
/// early. The UUID prefixes the first frame only.
fn padding_blocks(
    uuid: Option<&[u8; 16]>,
    command: u8,
    content: &[u8],
    is_tls: bool,
) -> Vec<Vec<u8>> {
    if content.len() <= MAX_FRAME_CONTENT {
        return vec![padding_block(uuid, command, content, is_tls)];
    }
    let chunks: Vec<&[u8]> = content.chunks(MAX_FRAME_CONTENT).collect();
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| {
            padding_block(
                if index == 0 { uuid } else { None },
                if index == last {
                    command
                } else {
                    COMMAND_CONTINUE
                },
                chunk,
                is_tls,
            )
        })
        .collect()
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
    runtime::spawn_scoped(async move {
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
                Ok(0) | Err(_) => {
                    if let Some(splice) = &splice_write {
                        splice.diag_write_event("eof".to_string());
                    }
                    break;
                }
                Ok(n) => {
                    // No holding or merging across writes:
                    // each app chunk is one vision.go Write
                    // buffer (lone CCS and <= 6 byte prefixes
                    // go out as continue blocks below).
                    let data: Vec<u8> = buf[..n].to_vec();
                    if let Some(splice) = &splice_write {
                        splice.diag_write_event(format!("read n={} head={}", n, diag_head(&data)));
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
                        splice.set_diag_hrr(f.hrr_count > 0);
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
                    // was continue (e.g. a lone CCS), not
                    // "nothing sent yet".
                    if let Some(splice) = &splice_write {
                        splice.set_diag_uplink_command(command);
                    }
                    // vision.go Write: the whole buffer goes
                    // in one padding block, with no merge
                    // window for a queued next record: a
                    // Finished-only direct block is followed
                    // by the HEAD record raw.
                    let had_uuid = write_uuid.is_some();
                    let blocks = padding_blocks(write_uuid.as_ref(), command, &data, is_tls);
                    write_uuid = None;
                    let mut write_failed = false;
                    for (index, block) in blocks.iter().enumerate() {
                        if let Some(splice) = &splice_write {
                            let content_len = data
                                .len()
                                .saturating_sub(index * MAX_FRAME_CONTENT)
                                .min(MAX_FRAME_CONTENT);
                            let block_command = if index + 1 == blocks.len() {
                                command
                            } else {
                                COMMAND_CONTINUE
                            };
                            splice.diag_up_block(
                                block_command,
                                content_len,
                                block.len()
                                    - content_len
                                    - 5
                                    - if index == 0 && had_uuid { 16 } else { 0 },
                            );
                        }
                        if wr.write_all(block).await.is_err() {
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
                        // vision.go sleeps 5ms only when the
                        // same Write still has raw tail
                        // buffers after the direct block.
                        // Async equivalent: bytes already
                        // queued on the app side when the ack
                        // barrier completes are that tail —
                        // sleep, then send them raw. Nothing
                        // queued means later data is a new
                        // write and goes raw immediately
                        // (vision.go directWrite path), with
                        // no pause.
                        let mut tail = [0u8; CHUNK];
                        let tail_len = match tokio::time::timeout(
                            std::time::Duration::ZERO,
                            app_rd.read(&mut tail),
                        )
                        .await
                        {
                            Ok(Ok(m)) => m,
                            _ => 0,
                        };
                        splice.diag_write_event(format!(
                            "direct tail_queued={tail_len} sleep5={}",
                            tail_len > 0
                        ));
                        if tail_len > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        }
                        splice.set_raw_write();
                        is_padding = false;
                        if tail_len > 0 && wr.write_all(&tail[..tail_len]).await.is_err() {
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
    runtime::spawn_scoped(async move {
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
                    if let Err(class) = validate_frame_header(
                        current_command,
                        remaining_content as usize,
                        remaining_padding as usize,
                    ) {
                        // Over-cap / invalid frame: the peer
                        // is not speaking Vision framing.
                        // Count it (diagnostic) and terminate
                        // instead of buffering on peer-declared
                        // u16 lengths.
                        if let Some(splice) = &splice {
                            if class == "oversized-frame" {
                                splice.diag_oversized_frame();
                            }
                            splice.diag_write_event(format!(
                                "frame_rejected class={class} cmd={current_command} content={remaining_content} padding={remaining_padding}"
                            ));
                        }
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
                            splice.set_diag_hrr(f.hrr_count > 0);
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

    fn server_hello(cipher: [u8; 2]) -> Vec<u8> {
        let mut hello = vec![22u8, 3, 3, 0, 0, 2, 0, 0, 0, 3, 3];
        hello.resize(43, 0);
        hello.push(32); // session id len (echoed)
        hello.resize(43 + 1 + 32, 0);
        hello.extend_from_slice(&cipher);
        hello.push(0); // compression
        hello.extend_from_slice(&6u16.to_be_bytes()); // ext len
        hello.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let record_len = (hello.len() - 5) as u16;
        hello[3..5].copy_from_slice(&record_len.to_be_bytes());
        let hs_len = (hello.len() - 9) as u32;
        hello[6..9].copy_from_slice(&hs_len.to_be_bytes()[1..]);
        hello
    }

    fn hello_retry_request(cipher: [u8; 2]) -> Vec<u8> {
        let mut hello = server_hello(cipher);
        hello[11..43].copy_from_slice(&HRR_RANDOM);
        hello
    }

    /// Feed a TLS 1.3 ServerHello in a continue block so XTLS
    /// is enabled on the write side; returns after the app
    /// side has received it.
    async fn feed_server_hello(
        stream: &mut BoxStream,
        server: &mut tokio::io::DuplexStream,
        uuid: [u8; 16],
    ) {
        let hello = server_hello([0x13, 0x01]);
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
    }

    /// Read one padding block; returns (command, content,
    /// total wire bytes including uuid/header/padding).
    async fn read_block(
        server: &mut tokio::io::DuplexStream,
        uuid: Option<[u8; 16]>,
    ) -> (u8, Vec<u8>, u64) {
        let mut total = 0u64;
        if let Some(uuid) = uuid {
            let mut got = [0u8; 16];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, uuid);
            total += 16;
        }
        let mut head = [0u8; 5];
        server.read_exact(&mut head).await.unwrap();
        total += 5;
        let content = u16::from_be_bytes([head[1], head[2]]) as usize;
        let padding = u16::from_be_bytes([head[3], head[4]]) as usize;
        let mut rest = vec![0u8; content + padding];
        server.read_exact(&mut rest).await.unwrap();
        total += (content + padding) as u64;
        rest.truncate(content);
        (head[0], rest, total)
    }

    fn client_hello() -> Vec<u8> {
        let mut hello = vec![22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        hello.resize(64, 0);
        hello
    }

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
        // 17 03 03 (Len() > 6) ends padding. A lone CCS
        // and CCS + Finished coalesced stay continue; the
        // Finished record alone is the direct block and
        // HEAD follows raw.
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
        // Coalesced CCS + Finished + HEAD in one write:
        // vision.go Write keeps the whole buffer in ONE
        // continue block because it does not start with
        // application data.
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
        // Raw only after the ack barrier (nothing queued,
        // so no 5ms tail pause).
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(splice.raw_write());
        stream.write_all(b"raw-uplink").await.unwrap();
        let mut raw = [0u8; 10];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-uplink");
    }

    #[tokio::test]
    async fn uplink_direct_finished_only_queued_head_goes_raw() {
        // Official shape, no merge window: the Finished
        // record alone is the direct block even when the
        // HEAD record is queued right behind it; HEAD then
        // travels raw after the ack barrier (queued tail,
        // so the 5ms pause applies before it).
        let uuid = [13u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let splice = common::VisionSplice::new();
        splice.set_bridge_armed();
        let mut stream = common::with_vision_splice(splice.clone(), async move {
            wrap_vless_response(Box::pin(client), Some(uuid), 0)
        })
        .await;
        feed_server_hello(&mut stream, &mut server, uuid).await;
        stream.write_all(&client_hello()).await.unwrap();
        let (command, _, mut written) = read_block(&mut server, Some(uuid)).await;
        assert_eq!(command, COMMAND_CONTINUE);
        let finished = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
        let head = [23u8, 3, 3, 0, 4, 5, 6, 7, 8];
        stream.write_all(&finished).await.unwrap();
        // Let the write task pick up Finished alone, then
        // queue HEAD while it waits at the ack barrier.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        stream.write_all(&head).await.unwrap();
        let (command, content, block_len) = read_block(&mut server, None).await;
        assert_eq!(command, COMMAND_DIRECT);
        assert_eq!(content, finished, "HEAD must not merge into direct");
        written += block_len;
        assert!(!splice.raw_write());
        splice.ack_write(written);
        // Queued tail: 5ms pause, then HEAD raw on the wire.
        let mut raw = [0u8; 9];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            server.read_exact(&mut raw),
        )
        .await
        .expect("raw HEAD must follow the direct block")
        .unwrap();
        assert_eq!(raw, head);
        assert!(splice.raw_write());
    }

    #[tokio::test]
    async fn uplink_official_shape_ccs_continue_finished_direct_head_raw() {
        // The restored official sequence (vision.go Write):
        // ClientHello continue, lone CCS continue (not held
        // or merged), Finished direct, HEAD raw.
        let uuid = [17u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let splice = common::VisionSplice::new();
        splice.set_bridge_armed();
        let mut stream = common::with_vision_splice(splice.clone(), async move {
            wrap_vless_response(Box::pin(client), Some(uuid), 0)
        })
        .await;
        feed_server_hello(&mut stream, &mut server, uuid).await;
        let hello = client_hello();
        stream.write_all(&hello).await.unwrap();
        let (command, content, mut written) = read_block(&mut server, Some(uuid)).await;
        assert_eq!(command, COMMAND_CONTINUE);
        assert_eq!(content, hello);
        // Lone CCS: its own continue block, immediately.
        let ccs = [20u8, 3, 3, 0, 1, 1];
        stream.write_all(&ccs).await.unwrap();
        let (command, content, block_len) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_block(&mut server, None),
        )
        .await
        .expect("lone CCS must not be held");
        assert_eq!(command, COMMAND_CONTINUE);
        assert_eq!(content, ccs);
        written += block_len;
        // Finished: the direct block.
        let finished = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
        stream.write_all(&finished).await.unwrap();
        let (command, content, block_len) = read_block(&mut server, None).await;
        assert_eq!(command, COMMAND_DIRECT);
        assert_eq!(content, finished);
        written += block_len;
        splice.ack_write(written);
        // HEAD written after the barrier: new write, raw
        // immediately (no queued tail, no 5ms pause needed
        // for correctness of the byte shape).
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(splice.raw_write());
        let head = [23u8, 3, 3, 0, 4, 5, 6, 7, 8];
        stream.write_all(&head).await.unwrap();
        let mut raw = [0u8; 9];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(raw, head);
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
    async fn uplink_split_app_data_header_stays_continue() {
        // Official Len() > 6: a split application-data
        // header ([23, 3] then the rest) is not held or
        // merged; both pieces stay padding-continue. Two
        // whole records in one write end padding in one
        // end block (no XTLS here).
        for split in [true, false] {
            let uuid = [5u8; 16];
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            let mut stream = wrap_vless_response(Box::pin(client), Some(uuid), 0);
            stream.write_all(&client_hello()).await.unwrap();
            let (command, _, _) = read_block(&mut server, Some(uuid)).await;
            assert_eq!(command, COMMAND_CONTINUE, "split={split}");
            let record = [23u8, 3, 3, 0, 4, 1, 2, 3, 4];
            if split {
                stream.write_all(&record[..2]).await.unwrap();
                let (command, content, _) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    read_block(&mut server, None),
                )
                .await
                .expect("<=6B prefix must not be held");
                assert_eq!(command, COMMAND_CONTINUE);
                assert_eq!(content, &record[..2]);
                stream.write_all(&record[2..]).await.unwrap();
                let (command, content, _) = read_block(&mut server, None).await;
                assert_eq!(command, COMMAND_CONTINUE);
                assert_eq!(content, &record[2..]);
            } else {
                let mut two = record.to_vec();
                two.extend_from_slice(&record);
                stream.write_all(&two).await.unwrap();
                let (command, content, _) = read_block(&mut server, None).await;
                assert_eq!(command, COMMAND_END);
                assert_eq!(content, two);
            }
        }
    }

    #[test]
    fn filter_counter_is_shared_between_directions() {
        // vision.go numberOfPacketToFilter: one budget of 8
        // drained by read and write buffers alike.
        let mut filter = Filter::new();
        assert_eq!(filter.packets_left(), 8);
        filter.filter_write(&client_hello());
        assert_eq!(filter.packets_left(), 7);
        filter.filter_read(b"not a server hello");
        assert_eq!(filter.packets_left(), 6);
        filter.filter_write(&[20u8, 3, 3, 0, 1, 1]);
        assert_eq!(filter.packets_left(), 5);
        // Completing the ServerHello zeroes the budget.
        filter.filter_read(&server_hello([0x13, 0x01]));
        assert_eq!(filter.packets_left(), 0);
        assert!(filter.enable_xtls);
    }

    #[test]
    fn xtls_cipher_table_includes_ccm_excludes_ccm8() {
        // Official tls13CipherSuiteDic minus
        // TLS_AES_128_CCM_8_SHA256: 0x1304 enables XTLS,
        // 0x1305 does not.
        for (cipher, expected) in [
            ([0x13, 0x01], true),
            ([0x13, 0x02], true),
            ([0x13, 0x03], true),
            ([0x13, 0x04], true),
            ([0x13, 0x05], false),
        ] {
            let mut filter = Filter::new();
            filter.filter_read(&server_hello(cipher));
            assert_eq!(filter.cipher, u16::from_be_bytes(cipher));
            assert_eq!(filter.enable_xtls, expected, "cipher {cipher:02x?}");
        }
    }
    #[test]
    fn frame_header_hard_cap_8192() {
        assert!(validate_frame_header(COMMAND_CONTINUE, 8192, 8192).is_ok());
        assert!(validate_frame_header(COMMAND_DIRECT, 0, 0).is_ok());
        assert_eq!(
            validate_frame_header(COMMAND_CONTINUE, 8193, 0),
            Err("oversized-frame")
        );
        assert_eq!(
            validate_frame_header(COMMAND_CONTINUE, 0, 8193),
            Err("oversized-frame")
        );
        assert_eq!(validate_frame_header(3, 1, 0), Err("invalid-command"));
    }

    #[test]
    fn padding_blocks_split_over_cap_terminal_command_last() {
        let uuid = [4u8; 16];
        let content: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let blocks = padding_blocks(Some(&uuid), COMMAND_DIRECT, &content, false);
        assert_eq!(blocks.len(), 3);
        let mut reassembled = Vec::new();
        for (index, block) in blocks.iter().enumerate() {
            let header_at = if index == 0 { 16 } else { 0 };
            if index == 0 {
                assert_eq!(&block[..16], &uuid);
            }
            let command = block[header_at];
            let content_len =
                u16::from_be_bytes([block[header_at + 1], block[header_at + 2]]) as usize;
            let padding_len =
                u16::from_be_bytes([block[header_at + 3], block[header_at + 4]]) as usize;
            assert!(content_len <= MAX_FRAME_CONTENT, "frame {index} over cap");
            assert_eq!(
                command,
                if index == blocks.len() - 1 {
                    COMMAND_DIRECT
                } else {
                    COMMAND_CONTINUE
                }
            );
            assert_eq!(block.len(), header_at + 5 + content_len + padding_len);
            reassembled.extend_from_slice(&block[header_at + 5..header_at + 5 + content_len]);
        }
        assert_eq!(reassembled, content);
        // Single-frame truncation guard: padding_block alone
        // never emits an over-cap (or u16-wrapped) length.
        let block = padding_block(None, COMMAND_CONTINUE, &content, false);
        assert_eq!(
            u16::from_be_bytes([block[1], block[2]]) as usize,
            MAX_FRAME_CONTENT
        );
    }

    #[tokio::test]
    async fn inbound_oversized_frame_rejected_and_counted() {
        let uuid = [6u8; 16];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let splice = common::VisionSplice::new();
        splice.set_bridge_armed();
        let mut stream = common::with_vision_splice(splice.clone(), async move {
            wrap_vless_response(Box::pin(client), Some(uuid), 0)
        })
        .await;
        // Header declares 8193 content bytes: rejected at
        // the header, before any content arrives.
        let mut wire = vec![0u8, 0];
        wire.extend_from_slice(&uuid);
        wire.push(COMMAND_CONTINUE);
        wire.extend_from_slice(&8193u16.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        server.write_all(&wire).await.unwrap();
        let mut got = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut got))
            .await
            .expect("oversized frame must terminate the stream")
            .unwrap();
        assert_eq!(n, 0, "no content may be delivered from an over-cap frame");
        assert_eq!(splice.diag_oversized_frames(), 1);
        assert!(
            splice.diag_summary().contains("oversized=1"),
            "{}",
            splice.diag_summary()
        );
    }

    #[test]
    fn filter_distinguishes_hrr_from_server_hello() {
        // HRR alone: TLS 1.3 cipher + supported_versions are
        // present, yet XTLS must not enable, the budget must
        // not zero, and the real ServerHello must still be
        // classified afterwards.
        let mut filter = Filter::new();
        filter.filter_read(&hello_retry_request([0x13, 0x01]));
        assert!(!filter.enable_xtls, "HRR must not enable xtls");
        assert!(!filter.server_hello_done);
        assert_eq!(filter.hrr_count, 1);
        assert_eq!(filter.packets_left(), 7);
        filter.filter_read(&server_hello([0x13, 0x02]));
        assert!(filter.enable_xtls);
        assert!(filter.server_hello_done);
        assert_eq!(filter.cipher, 0x1302);
        assert_eq!(filter.packets_left(), 0);
    }

    #[test]
    fn filter_hrr_split_and_coalesced_with_server_hello() {
        // Split HRR fragments, then HRR + real ServerHello
        // coalesced in one buffer: both classify correctly.
        let mut filter = Filter::new();
        for chunk in hello_retry_request([0x13, 0x01]).chunks(9) {
            filter.filter_read(chunk);
        }
        assert_eq!(filter.hrr_count, 1);
        assert!(!filter.enable_xtls);
        let mut filter = Filter::new();
        let mut coalesced = hello_retry_request([0x13, 0x01]);
        coalesced.extend_from_slice(&server_hello([0x13, 0x03]));
        filter.filter_read(&coalesced);
        assert_eq!(filter.hrr_count, 1);
        assert!(
            filter.enable_xtls,
            "coalesced real ServerHello must classify"
        );
        assert_eq!(filter.cipher, 0x1303);
        assert!(filter.server_hello_done);
    }
}
