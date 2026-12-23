//! V2Ray client transports (official: `transport/v2raywebsocket`,
//! `transport/v2rayhttp`, `transport/v2rayquic`,
//! `transport/v2raygrpc`, `transport/v2rayhttpupgrade`; xhttp is
//! the SBR extension in `transport/v2rayxhttp`, see xhttp.rs).
//!
//! Layering like official outbound constructors: dialer -> tls ->
//! transport -> protocol header. Default ALPN when tls.alpn is
//! empty: grpc/http "h2", httpupgrade "http/1.1", quic "h3"
//! (transport NewClient SetNextProtos calls).
//!
//! Deviations (explicit): each dial opens a fresh HTTP/2 or QUIC
//! connection (official grpc/http/quic transports pool one
//! connection per outbound and multiplex streams over it);
//! grpc keepalive ping is approximated with h2 PING frames.
//! WebSocket ping frames are answered with pong (RFC 6455
//! §5.5.2, as gorilla/websocket does for official/meow-rs/
//! clash-rs clients) and inbound frame length is capped.

use common::{
    msg, record_ws_ignored_frame_dropped, record_ws_malformed_frame, record_ws_oversized_frame,
    record_ws_pong_dropped, record_ws_relay_cancelled, BoxStream, CoreError, FrameBudget,
    PendingBuffer,
};
use option::{TlsOptions, Transport};
use tls::tls::tls_wrap_alpn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn random_bytes(n: usize) -> Vec<u8> {
    tls::tls13::rand_bytes(n)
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

pub fn base64_url_encode(data: &[u8]) -> String {
    base64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

/// Read an HTTP response head; returns (head, leftover).
async fn read_http_head(stream: &mut BoxStream) -> Result<(String, Vec<u8>), CoreError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("transport: empty HTTP response"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
            return Ok((head, buf[pos + 4..].to_vec()));
        }
        // F-TR5: official http.DefaultMaxHeaderBytes (1MiB).
        if buf.len() > 1024 * 1024 {
            return Err(msg("transport: HTTP response head too large"));
        }
    }
}

fn prepend_stream(leftover: Vec<u8>, stream: BoxStream) -> BoxStream {
    if leftover.is_empty() {
        return stream;
    }
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    runtime::spawn_scoped(async move {
        let _ = tokio::io::copy(&mut app_rd, &mut wr).await;
        let _ = wr.shutdown().await;
    });
    runtime::spawn_scoped(async move {
        if app_wr.write_all(&leftover).await.is_ok() {
            let _ = tokio::io::copy(&mut rd, &mut app_wr).await;
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

/// HTTP upgrade request head. A `Host` entry in transport headers
/// replaces the dial host (official v2raywebsocket sets req.Host
/// from headers); emitting both makes Host-routed servers hang or
/// reject. Same for httpupgrade.
fn upgrade_request(
    path: &str,
    host: &str,
    headers: &[(String, String)],
    extra: &[(String, String)],
) -> Result<String, CoreError> {
    // C-TR-5: path/host/headers come from subscription
    // config and were spliced raw — a CRLF in any of them
    // injected arbitrary request lines. Go's http.Request
    // write rejects invalid header fields and URLs with
    // control characters; validate the same surface here.
    fn valid_field(value: &str) -> bool {
        !value
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
    }
    fn valid_token(name: &str) -> bool {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    }
    if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(msg(format!("invalid upgrade request path: {path:?}")));
    }
    let effective_host = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .unwrap_or(host);
    if effective_host.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(msg(format!(
            "invalid upgrade request host: {effective_host:?}"
        )));
    }
    for (k, v) in extra.iter().chain(headers.iter()) {
        if !valid_token(k) {
            return Err(msg(format!("invalid header field name {k:?}")));
        }
        if !valid_field(v) {
            return Err(msg(format!("invalid header field value for {k:?}")));
        }
    }
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {effective_host}\r\n");
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("host") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    Ok(req)
}

async fn ws_handshake(
    mut stream: BoxStream,
    path: &str,
    headers: &[(String, String)],
    host: &str,
    early_header: &str,
    first: &[u8],
) -> Result<(BoxStream, Vec<u8>), CoreError> {
    // Official v2raywebsocket EarlyWebsocketConn.writeRequest:
    // empty early_data_header_name appends the base64url early
    // data to the request path; a named header carries it.
    let path_owned;
    let path = if !first.is_empty() && early_header.is_empty() {
        path_owned = format!("{path}{}", base64_url_encode(first));
        &path_owned
    } else {
        path
    };
    let key = base64_encode(&random_bytes(16));
    // Header order and User-Agent as Go http.Request.Write emits
    // them (official v2raywebsocket); some ws servers gate on UA.
    let mut extra = vec![
        ("Upgrade".to_string(), "websocket".to_string()),
        ("Connection".to_string(), "Upgrade".to_string()),
        ("Sec-WebSocket-Version".to_string(), "13".to_string()),
        ("Sec-WebSocket-Key".to_string(), key.clone()),
    ];
    if !first.is_empty() && !early_header.is_empty() {
        extra.push((early_header.to_string(), base64_url_encode(first)));
    }
    let mut headers = headers.to_vec();
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(("User-Agent".to_string(), "Go-http-client/1.1".to_string()));
    }
    let req = upgrade_request(path, host, &headers, &extra)?;
    let handshake = async {
        stream.write_all(req.as_bytes()).await?;
        read_http_head(&mut stream).await
    };
    let (head, leftover) = tokio::time::timeout(std::time::Duration::from_secs(15), handshake)
        .await
        .map_err(|_| msg("websocket: handshake timeout"))??;
    if !head.starts_with("HTTP/1.1 101") {
        return Err(msg(format!(
            "websocket: unexpected status: {}",
            head.lines().next().unwrap_or("")
        )));
    }
    // RFC 6455 §4.1: the server must prove it understood the
    // upgrade via Sec-WebSocket-Accept = base64(sha1(key+GUID))
    // (sagernet/ws Upgrade verifies it; a plain HTTP 101 from a
    // non-websocket endpoint must not be treated as upgraded).
    let expected_accept = ws_accept_key(&key);
    let accept_ok = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && value.trim() == expected_accept
        })
    });
    if !accept_ok {
        return Err(msg("websocket: invalid Sec-WebSocket-Accept"));
    }
    Ok((stream, leftover))
}

/// Sec-WebSocket-Accept for a client key (RFC 6455 §1.3).
pub fn ws_accept_key(key: &str) -> String {
    use sha1::Digest;
    base64_encode(&sha1::Sha1::digest(
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    ))
}

/// Inbound WebSocket frame payload cap. Without it a peer can
/// declare a gigantic frame length and the pending buffer grows
/// without bound waiting for a payload that never completes.
/// 4 MiB is far above the frame sizes v2ray-style servers emit
/// (typically <= 64 KiB) while bounding per-connection memory.
const MAX_WS_FRAME: usize = 4 * 1024 * 1024;

/// WebSocket frame budget: the payload cap above, plus a
/// buffered cap of one maximal frame, its largest header
/// (2 + 8 length + 4 mask) and one read chunk of coalesced
/// bytes beyond an incomplete frame — the bound the reader
/// already had implicitly, now checked before extending.
const WS_FRAME_BUDGET: FrameBudget = FrameBudget::new(MAX_WS_FRAME, MAX_WS_FRAME + 14 + 16 * 1024);

/// Frame pumps for an established websocket. The reader queues
/// control replies (pong for ping, close echo) to the writer
/// task over a channel so all writes to the socket stay in one
/// task and cannot interleave mid-frame.
///
/// Failure propagation is bidirectional: whichever direction
/// ends first (app EOF, socket EOF/error, malformed or
/// oversized frame, app read side gone) cancels the other
/// through a shared token, including a direction currently
/// blocked in a backpressured write — previously a dead
/// writer left the reader parked on the socket and the app
/// read side never saw EOF. The one exception is a peer
/// close frame: the reader queues the close echo and lets
/// the writer send it before tearing down (if the echo
/// cannot be queued, it cancels instead).
///
/// Idle behaviour: both tasks park in `select!` on I/O and
/// the cancellation notify only. There is no timer, interval
/// or periodic wakeup in the relay; an idle connection
/// consumes no wakeups until bytes arrive or it is closed.
fn ws_pump(
    stream: BoxStream,
    leftover: Vec<u8>,
    mut app_rd: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut app_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    // Client frames are masked and a normal-closure frame
    // is sent on exit (official WebsocketConn.Close); server
    // frames are unmasked and the existing server behaviour
    // (close echo only, then FIN) is preserved.
    masked: bool,
    // Server early data, delivered to the app before any
    // frame payload; empty on the client side.
    early: Vec<u8>,
) {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<(u8, Vec<u8>)>(64);
    let cancel = runtime::CancellationToken::new();
    // Set by the reader on a clean socket EOF: the writer
    // should still attempt the normal-closure frame before
    // shutting down, as it did when it learned of the EOF
    // through the control channel closing.
    let send_close_on_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let cancel = cancel.clone();
        let send_close_on_cancel = send_close_on_cancel.clone();
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            // Retained frame scratch, reused for every frame
            // instead of allocating per write.
            let mut scratch: Vec<u8> = Vec::new();
            let mut close_sent = false;
            let mut cancelled = false;
            'writer: loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        cancelled = true;
                        break;
                    }
                    ctrl = ctrl_rx.recv() => {
                        match ctrl {
                            Some((opcode, payload)) => {
                                let is_close = opcode == 0x8;
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => {
                                        cancelled = true;
                                        break 'writer;
                                    }
                                    written = write_ws_frame(&mut wr, &mut scratch, opcode, &payload, masked) => {
                                        if written.is_err() {
                                            break 'writer;
                                        }
                                    }
                                }
                                if is_close {
                                    // Peer close echoed: the
                                    // relay is closing, tear
                                    // the reader down now
                                    // instead of waiting for
                                    // the control channel or
                                    // the app to close.
                                    close_sent = true;
                                    break 'writer;
                                }
                            }
                            None => break,
                        }
                    }
                    read = app_rd.read(&mut buf) => {
                        match read {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => {
                                        cancelled = true;
                                        break 'writer;
                                    }
                                    written = write_ws_frame(&mut wr, &mut scratch, 0x2, &buf[..n], masked) => {
                                        if written.is_err() {
                                            break 'writer;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if cancelled {
                record_ws_relay_cancelled();
            }
            // Wake the reader promptly; do not wait for the
            // close-frame write below to finish first.
            cancel.cancel();
            // C-TR-4: official WebsocketConn.Close sends a
            // StatusNormalClosure close frame before closing
            // the TCP connection (conn.go); a bare FIN leaves
            // the peer reporting an abnormal closure. Skip it
            // when a close was already echoed, or when the
            // reader failed (malformed/oversized/error: the
            // peer is not owed a graceful close and the
            // socket may be unwritable).
            if masked
                && !close_sent
                && (!cancelled || send_close_on_cancel.load(std::sync::atomic::Ordering::Relaxed))
            {
                let _ = write_ws_frame(&mut wr, &mut scratch, 0x8, &1000u16.to_be_bytes(), masked)
                    .await;
            }
            let _ = wr.shutdown().await;
        });
    }
    runtime::spawn_scoped(async move {
        if !early.is_empty() && app_wr.write_all(&early).await.is_err() {
            let _ = app_wr.shutdown().await;
            cancel.cancel();
            return;
        }
        let mut pending = PendingBuffer::from_leftover(leftover);
        let mut chunk = [0u8; 16 * 1024];
        let mut cancelled = false;
        let mut echo_queued = false;
        // F-TR3 fragmentation state: Some(true) inside a
        // binary message, Some(false) inside a text message
        // (discarded whole, continuations included).
        let mut fragmented: Option<bool> = None;
        'outer: loop {
            // Parse one complete frame, reading more only
            // while the buffered bytes are an incomplete
            // frame. Declared lengths are budget-checked
            // from the header, before buffering toward them.
            let head = loop {
                match parse_ws_header(pending.as_slice(), !masked) {
                    Ok(Some(head)) if pending.len() >= head.header_len + head.payload_len => {
                        break head;
                    }
                    Ok(Some(_)) | Ok(None) => {}
                    Err(WsParseError::Oversized) => {
                        record_ws_oversized_frame();
                        break 'outer;
                    }
                    Err(WsParseError::Malformed) => {
                        record_ws_malformed_frame();
                        break 'outer;
                    }
                }
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        cancelled = true;
                        break 'outer;
                    }
                    read = rd.read(&mut chunk) => {
                        match read {
                            Ok(0) => {
                                send_close_on_cancel
                                    .store(true, std::sync::atomic::Ordering::Relaxed);
                                break 'outer;
                            }
                            Err(_) => break 'outer,
                            Ok(n) => {
                                if pending
                                    .extend_checked(&WS_FRAME_BUDGET, &chunk[..n])
                                    .is_err()
                                {
                                    record_ws_oversized_frame();
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
            };
            let total = head.header_len + head.payload_len;
            if let Some(mask) = head.mask {
                // Unmask in place in the retained buffer; no
                // payload copy for data frames.
                for (i, byte) in pending.as_mut_slice()[head.header_len..total]
                    .iter_mut()
                    .enumerate()
                {
                    *byte ^= mask[i % 4];
                }
            }
            // F-TR3: continuation only inside a fragmented
            // message; a new data frame inside one is a
            // protocol error. Text messages are discarded
            // whole (official WebsocketConn.Read).
            let deliver = match head.opcode {
                0x0 => match fragmented {
                    Some(binary) => {
                        if head.fin {
                            fragmented = None;
                        }
                        binary
                    }
                    None => {
                        record_ws_malformed_frame();
                        break 'outer;
                    }
                },
                0x1 | 0x2 => {
                    if fragmented.is_some() {
                        record_ws_malformed_frame();
                        break 'outer;
                    }
                    if !head.fin {
                        fragmented = Some(head.opcode == 0x2);
                    }
                    head.opcode == 0x2
                }
                _ => false,
            };
            match head.opcode {
                0x0 | 0x1 | 0x2 if !deliver => {
                    record_ws_ignored_frame_dropped();
                    pending.consume(total);
                }
                0x0 | 0x2 => {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            cancelled = true;
                            break 'outer;
                        }
                        written = app_wr.write_all(
                            &pending.as_slice()[head.header_len..total],
                        ) => {
                            if written.is_err() {
                                break 'outer;
                            }
                        }
                    }
                    pending.consume(total);
                }
                // Ping: reply pong with identical payload
                // (RFC 6455 §5.5.2). Servers that heartbeat with
                // ping drop clients that never pong.
                0x9 => {
                    let payload = pending.as_slice()[head.header_len..total].to_vec();
                    pending.consume(total);
                    // Bounded queue: a ping flood drops pongs
                    // (counted) instead of growing memory; a
                    // dead writer ends the connection.
                    match ctrl_tx.try_send((0xA, payload)) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            record_ws_pong_dropped();
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                // Close: echo close, then end the read side.
                // Suppress cancellation only if the echo was
                // actually queued for the writer to send.
                0x8 => {
                    let payload = pending.as_slice()[head.header_len..total].to_vec();
                    pending.consume(total);
                    echo_queued = ctrl_tx.try_send((0x8, payload)).is_ok();
                    break;
                }
                _ => {
                    // Pong, text and reserved: discarded by
                    // design, now counted.
                    record_ws_ignored_frame_dropped();
                    pending.consume(total);
                }
            }
        }
        if cancelled {
            record_ws_relay_cancelled();
        }
        let _ = app_wr.shutdown().await;
        if !echo_queued {
            cancel.cancel();
        }
    });
}

/// Frame pumps for an established websocket (client side).
fn ws_bridge(stream: BoxStream, leftover: Vec<u8>) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (app_rd, app_wr) = tokio::io::split(bridge);
    ws_pump(stream, leftover, app_rd, app_wr, true, Vec::new());
    Box::pin(app)
}

/// Frame pumps for an accepted websocket (server side):
/// same relay as the client — frame budget, buffer reuse,
/// bidirectional failure propagation, counted discards —
/// with unmasked server frames and `early` data delivered
/// to the app first. Previously the inbound server carried
/// a second copy of the frame parser and pumps without
/// cancellation between directions.
pub fn ws_server_bridge(stream: BoxStream, early: Vec<u8>) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (app_rd, app_wr) = tokio::io::split(bridge);
    ws_pump(stream, Vec::new(), app_rd, app_wr, false, early);
    Box::pin(app)
}

/// transport/v2raywebsocket client: HTTP upgrade + masked binary
/// frames. max_early_data: the first write (up to the limit) is
/// sent base64url appended to the path (empty
/// early_data_header_name) or in the named header, like
/// official; the handshake therefore waits briefly for the
/// first write.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn ws_wrap(
    stream: BoxStream,
    path: Option<&str>,
    headers: &[(String, String)],
    max_early_data: u32,
    early_data_header_name: &str,
    host: &str,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        ws_wrap_inner(
            stream,
            path,
            headers,
            max_early_data,
            early_data_header_name,
            host,
        )
        .await?,
        underlay_fd,
    ))
}

async fn ws_wrap_inner(
    stream: BoxStream,
    path: Option<&str>,
    headers: &[(String, String)],
    max_early_data: u32,
    early_data_header_name: &str,
    host: &str,
) -> Result<BoxStream, CoreError> {
    let path = path.unwrap_or("/");
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let headers = headers.to_vec();
    let host = host.to_string();
    // Empty name = path-suffix early data (official); the
    // Sec-WebSocket-Protocol form is selected by naming it
    // (clash/mihomo provider conversion does so explicitly).
    let early_header = early_data_header_name.to_string();
    // Without early data the upgrade handshake completes before
    // returning, so failures surface as dial errors (official
    // v2raywebsocket DialContext) instead of a silent hang.
    if max_early_data == 0 {
        let (stream, leftover) =
            ws_handshake(stream, &path, &headers, &host, &early_header, &[]).await?;
        return Ok(ws_bridge(stream, leftover));
    }
    // C-TR-6: official EarlyWebsocketConn defers the
    // upgrade to the first Write (early data = that write,
    // capped at max_early_data; the remainder is written
    // after the handshake) and returns handshake errors to
    // the writer. The previous bridge waited 200ms for a
    // first write, preallocated max_early_data bytes (up
    // to 4 GiB from config) and swallowed handshake errors
    // into a silent EOF.
    Ok(Box::pin(EarlyWsStream {
        stream: Some(stream),
        path,
        headers,
        host,
        early_header,
        max_early_data: max_early_data as usize,
        handshake: None,
        app: None,
        late_data: Vec::new(),
        late_sent: 0,
        first_write_len: None,
        error: None,
        read_waker: None,
    }))
}

/// Lazy websocket stream (v2raywebsocket EarlyWebsocketConn):
/// no bytes move until the first write starts the upgrade;
/// reads wait for that, like official Read on the create
/// channel.
type EarlyHandshake =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send>>;

struct EarlyWsStream {
    stream: Option<BoxStream>,
    path: String,
    headers: Vec<(String, String)>,
    host: String,
    early_header: String,
    max_early_data: usize,
    handshake: Option<EarlyHandshake>,
    app: Option<BoxStream>,
    /// First-write bytes beyond max_early_data, written to
    /// the bridge once the handshake completes.
    late_data: Vec<u8>,
    late_sent: usize,
    /// Length of the first write, reported only once the
    /// handshake it triggered completes (official Write
    /// returns the handshake error).
    first_write_len: Option<usize>,
    error: Option<String>,
    read_waker: Option<std::task::Waker>,
}

impl EarlyWsStream {
    /// Poll the handshake; on success install the bridge
    /// app stream. Returns Err once, then the stored error.
    fn poll_handshake(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.app.is_some() {
            return std::task::Poll::Ready(Ok(()));
        }
        if let Some(error) = &self.error {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                error.clone(),
            )));
        }
        let Some(handshake) = &mut self.handshake else {
            return std::task::Poll::Pending;
        };
        match handshake.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Ok(app)) => {
                self.app = Some(app);
                self.handshake = None;
                if let Some(waker) = self.read_waker.take() {
                    waker.wake();
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => {
                self.handshake = None;
                self.error = Some(e.to_string());
                if let Some(waker) = self.read_waker.take() {
                    waker.wake();
                }
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    e.to_string(),
                )))
            }
        }
    }

    fn start_handshake(&mut self, first_write: &[u8]) {
        let early_len = first_write.len().min(self.max_early_data);
        let early = first_write[..early_len].to_vec();
        self.late_data = first_write[early_len..].to_vec();
        let stream = self.stream.take().expect("handshake starts once");
        let path = self.path.clone();
        let headers = self.headers.clone();
        let host = self.host.clone();
        let early_header = self.early_header.clone();
        self.handshake = Some(Box::pin(async move {
            let (stream, leftover) =
                ws_handshake(stream, &path, &headers, &host, &early_header, &early).await?;
            Ok(ws_bridge(stream, leftover))
        }));
    }
}

impl tokio::io::AsyncRead for EarlyWsStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.poll_handshake(cx) {
            std::task::Poll::Ready(Ok(())) => {
                let app = self.app.as_mut().expect("installed");
                std::pin::Pin::new(app).poll_read(cx, buf)
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => {
                self.read_waker = Some(cx.waker().clone());
                std::task::Poll::Pending
            }
        }
    }
}

impl tokio::io::AsyncWrite for EarlyWsStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.app.is_none() && self.handshake.is_none() && self.error.is_none() {
            if buf.is_empty() {
                return std::task::Poll::Ready(Ok(0));
            }
            self.start_handshake(buf);
            self.first_write_len = Some(buf.len());
        }
        if let Some(first_len) = self.first_write_len {
            return match self.poll_handshake(cx) {
                std::task::Poll::Ready(Ok(())) => {
                    self.first_write_len = None;
                    std::task::Poll::Ready(Ok(first_len))
                }
                std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => std::task::Poll::Pending,
            };
        }
        match self.poll_handshake(cx) {
            std::task::Poll::Ready(Ok(())) => {}
            std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
        // Flush buffered late data before accepting more.
        while self.late_sent < self.late_data.len() {
            let chunk = self.late_data[self.late_sent..].to_vec();
            let app = self.app.as_mut().expect("installed");
            match std::pin::Pin::new(app).poll_write(cx, &chunk) {
                std::task::Poll::Ready(Ok(n)) => self.late_sent += n,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        let app = self.app.as_mut().expect("installed");
        std::pin::Pin::new(app).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.poll_handshake(cx) {
            std::task::Poll::Ready(Ok(())) => {
                let app = self.app.as_mut().expect("installed");
                std::pin::Pin::new(app).poll_flush(cx)
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            // Nothing written yet: nothing to flush, and
            // official does not start the upgrade on flush.
            std::task::Poll::Pending => std::task::Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.app.is_none() && self.handshake.is_none() {
            // Closed before the first write: official Close
            // closes the raw conn and fails later writes.
            self.stream = None;
            self.error = Some("websocket: closed before handshake".to_string());
            return std::task::Poll::Ready(Ok(()));
        }
        match self.poll_handshake(cx) {
            std::task::Poll::Ready(Ok(())) => {
                let app = self.app.as_mut().expect("installed");
                std::pin::Pin::new(app).poll_shutdown(cx)
            }
            std::task::Poll::Ready(Err(_)) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// Encode one frame (masked for clients, plain for
/// servers, RFC 6455 §5.3) into a retained scratch
/// buffer (RFC 6455 §5.3). The payload passes the frame
/// budget before the scratch reserves space for it; masking
/// is applied in place over the copied payload.
fn encode_ws_frame_into(
    scratch: &mut Vec<u8>,
    opcode: u8,
    payload: &[u8],
    masked: bool,
) -> std::io::Result<()> {
    WS_FRAME_BUDGET
        .check_payload(payload.len())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let mask = if masked { random_bytes(4) } else { Vec::new() };
    let mask_bit = if masked { 0x80 } else { 0 };
    scratch.clear();
    let n = payload.len();
    let header_len = if n < 126 {
        2
    } else if n <= 0xFFFF {
        4
    } else {
        10
    } + mask.len();
    scratch.reserve(header_len + n);
    scratch.push(0x80 | (opcode & 0x0F));
    if n < 126 {
        scratch.push(mask_bit | n as u8);
    } else if n <= 0xFFFF {
        scratch.push(mask_bit | 126);
        scratch.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        scratch.push(mask_bit | 127);
        scratch.extend_from_slice(&(n as u64).to_be_bytes());
    }
    scratch.extend_from_slice(&mask);
    let payload_at = scratch.len();
    scratch.extend_from_slice(payload);
    if masked {
        for (i, byte) in scratch[payload_at..].iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    Ok(())
}

async fn write_ws_frame(
    wr: &mut tokio::io::WriteHalf<BoxStream>,
    scratch: &mut Vec<u8>,
    opcode: u8,
    payload: &[u8],
    masked: bool,
) -> std::io::Result<()> {
    encode_ws_frame_into(scratch, opcode, payload, masked)?;
    wr.write_all(scratch).await
}

/// Why an inbound frame header was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsParseError {
    /// Declared payload above the frame budget.
    Oversized,
    /// Framing-rule violation (fragmented or oversized
    /// control frame, RFC 6455 §5.5).
    Malformed,
}

/// Parsed inbound frame header; the payload follows at
/// `header_len` for `payload_len` bytes in the same buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WsFrameHead {
    fin: bool,
    opcode: u8,
    header_len: usize,
    payload_len: usize,
    mask: Option<[u8; 4]>,
}

/// Parse one frame header from `buf`. Ok(None) = need more
/// bytes to decide; Err = the connection must be dropped.
/// The declared length is budget-checked from the header
/// alone, before the payload is buffered or allocated.
/// Control frames (opcode >= 0x8) must be unfragmented and
/// <= 125 bytes (RFC 6455 §5.5).
fn parse_ws_header(buf: &[u8], expect_masked: bool) -> Result<Option<WsFrameHead>, WsParseError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = buf[0] & 0x80 != 0;
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    // F-TR3: RSV bits must be zero without extensions,
    // reserved opcodes are protocol errors, and client
    // frames to a server must be masked (RFC 6455 5.1/5.2).
    if buf[0] & 0x70 != 0 || matches!(opcode, 0x3..=0x7 | 0xB..=0xF) {
        return Err(WsParseError::Malformed);
    }
    if expect_masked && !masked {
        return Err(WsParseError::Malformed);
    }
    let mut len = (buf[1] & 0x7F) as usize;
    let mut pos = 2;
    if len == 126 {
        if buf.len() < pos + 2 {
            return Ok(None);
        }
        len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
    } else if len == 127 {
        if buf.len() < pos + 8 {
            return Ok(None);
        }
        let len64 = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
        // Reject before the cast / header+len can overflow
        // and before buffering toward an absurd length.
        len = WS_FRAME_BUDGET
            .check_declared(len64)
            .map_err(|_| WsParseError::Oversized)?;
        pos += 8;
    }
    if WS_FRAME_BUDGET.check_payload(len).is_err() {
        return Err(WsParseError::Oversized);
    }
    if opcode >= 0x8 && (!fin || len > 125) {
        return Err(WsParseError::Malformed);
    }
    let mask = if masked {
        if buf.len() < pos + 4 {
            return Ok(None);
        }
        let m: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
        pos += 4;
        Some(m)
    } else {
        None
    };
    Ok(Some(WsFrameHead {
        fin,
        opcode,
        header_len: pos,
        payload_len: len,
        mask,
    }))
}

/// transport/v2rayhttpupgrade client.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn httpupgrade_wrap(
    stream: BoxStream,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    fallback_host: &str,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        httpupgrade_wrap_inner(stream, host, path, headers, fallback_host).await?,
        underlay_fd,
    ))
}

async fn httpupgrade_wrap_inner(
    mut stream: BoxStream,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    fallback_host: &str,
) -> Result<BoxStream, CoreError> {
    let host = if host.is_empty() { fallback_host } else { host };
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let req = upgrade_request(
        &path,
        host,
        headers,
        &[
            ("Connection".to_string(), "Upgrade".to_string()),
            ("Upgrade".to_string(), "websocket".to_string()),
        ],
    )?;
    // Official DialContext bounds the whole upgrade by
    // C.TCPTimeout (15s).
    let handshake = async {
        stream.write_all(req.as_bytes()).await?;
        read_http_head(&mut stream).await
    };
    let (head, leftover) = tokio::time::timeout(std::time::Duration::from_secs(15), handshake)
        .await
        .map_err(|_| msg("v2ray-http-upgrade: handshake timeout"))??;
    let header_has_token = |name: &str, token: &str| {
        head.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case(name)
                    && value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case(token))
            })
        })
    };
    if !head.starts_with("HTTP/1.1 101")
        || !header_has_token("connection", "upgrade")
        || !header_has_token("upgrade", "websocket")
    {
        return Err(msg(format!(
            "v2ray-http-upgrade: unexpected status: {}",
            head.lines().next().unwrap_or("")
        )));
    }
    Ok(prepend_stream(leftover, stream))
}

// ---- HTTP/2 based transports (grpc / http) ----

/// Bridge an h2 request/response body pair to a duplex stream.
/// `frame` transforms app writes (grpc Hunk framing) and
/// `unframe` statefully transforms response chunks.
fn h2_bridge(
    send_stream: h2::SendStream<bytes::Bytes>,
    recv_stream: h2::RecvStream,
    grpc: bool,
) -> BoxStream {
    h2_bridge_trailers(send_stream, recv_stream, grpc, false)
}

fn h2_bridge_trailers(
    send_stream: h2::SendStream<bytes::Bytes>,
    mut recv_stream: h2::RecvStream,
    grpc: bool,
    grpc_trailers: bool,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let mut send_stream = send_stream;
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let data = if grpc {
                        grpc_frame(&buf[..n])
                    } else {
                        bytes::Bytes::copy_from_slice(&buf[..n])
                    };
                    if send_stream.send_data(data, false).is_err() {
                        break;
                    }
                }
            }
        }
        if grpc_trailers {
            let _ = send_stream.send_data(bytes::Bytes::new(), false);
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            let _ = send_stream.send_trailers(trailers);
        } else {
            let _ = send_stream.send_data(bytes::Bytes::new(), true);
        }
    });
    runtime::spawn_scoped(async move {
        let mut pending: Vec<u8> = Vec::new();
        while let Some(Ok(data)) = recv_stream.data().await {
            {
                let _ = recv_stream.flow_control().release_capacity(data.len());
                if grpc {
                    pending.extend_from_slice(&data);
                    loop {
                        match grpc_unframe(&mut pending) {
                            Ok(Some(payload)) => {
                                if app_wr.write_all(&payload).await.is_err() {
                                    return;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => return,
                        }
                    }
                } else if app_wr.write_all(&data).await.is_err() {
                    return;
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

fn h2_bridge_grpc(
    send_stream: h2::SendStream<bytes::Bytes>,
    response: h2::client::ResponseFuture,
) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let mut send_stream = send_stream;
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send_stream.send_data(grpc_frame(&buf[..n]), false).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = send_stream.send_data(bytes::Bytes::new(), true);
    });
    runtime::spawn_scoped(async move {
        let mut recv_stream = match response.await {
            Ok(response) if response.status() == http::StatusCode::OK => response.into_body(),
            _ => {
                let _ = app_wr.shutdown().await;
                return;
            }
        };
        let mut pending: Vec<u8> = Vec::new();
        while let Some(Ok(data)) = recv_stream.data().await {
            let _ = recv_stream.flow_control().release_capacity(data.len());
            pending.extend_from_slice(&data);
            loop {
                match grpc_unframe(&mut pending) {
                    Ok(Some(payload)) => {
                        if app_wr.write_all(&payload).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Box::pin(app)
}

/// gRPC message: [0][u32 len][protobuf Hunk{bytes data = 1}]
/// (transport/v2raygrpc/stream.proto).
pub fn grpc_frame(payload: &[u8]) -> bytes::Bytes {
    let mut hunk = vec![0x0au8];
    let mut len = payload.len();
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len > 0 {
            byte |= 0x80;
        }
        hunk.push(byte);
        if len == 0 {
            break;
        }
    }
    hunk.extend_from_slice(payload);
    let mut out = vec![0u8];
    out.extend_from_slice(&(hunk.len() as u32).to_be_bytes());
    out.extend_from_slice(&hunk);
    bytes::Bytes::from(out)
}

/// gRPC message cap: grpc-go's default max receive message
/// size is 4 MiB; without a cap a peer declaring a huge
/// message grows `pending` without bound.
const MAX_GRPC_MESSAGE: usize = 4 * 1024 * 1024;

pub fn grpc_unframe(pending: &mut Vec<u8>) -> Result<Option<Vec<u8>>, CoreError> {
    if pending.len() < 5 {
        return Ok(None);
    }
    if pending[0] != 0 {
        // Compressed-flag set: no compressor is negotiated on
        // the Tun method (grpc-go rejects it likewise).
        return Err(msg("grpc transport: compressed message not supported"));
    }
    let len = u32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]]) as usize;
    if len > MAX_GRPC_MESSAGE {
        return Err(msg("grpc transport: message too large"));
    }
    if pending.len() < 5 + len {
        return Ok(None);
    }
    let message: Vec<u8> = pending.drain(..5 + len).skip(5).collect();
    // Parse protobuf Hunk: field 1, wire type 2. Unknown
    // fields are skipped (protobuf semantics), malformed
    // varints/lengths are errors, never panics.
    let mut pos = 0;
    let mut payload = Vec::new();
    let read_varint = |message: &[u8], pos: &mut usize| -> Result<u64, CoreError> {
        let mut value: u64 = 0;
        for i in 0..10 {
            let byte = *message
                .get(*pos)
                .ok_or_else(|| msg("grpc transport: truncated hunk"))?;
            *pos += 1;
            if i == 9 && byte > 1 {
                return Err(msg("grpc transport: hunk varint overflow"));
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(msg("grpc transport: hunk varint overflow"))
    };
    while pos < message.len() {
        let tag = read_varint(&message, &mut pos)?;
        let (field, wire) = (tag >> 3, tag & 7);
        if field == 0 {
            return Err(msg("grpc transport: invalid hunk field"));
        }
        match wire {
            0 => {
                read_varint(&message, &mut pos)?;
            }
            1 => {
                pos = pos
                    .checked_add(8)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| msg("grpc transport: truncated hunk"))?;
            }
            2 => {
                let field_len = usize::try_from(read_varint(&message, &mut pos)?)
                    .map_err(|_| msg("grpc transport: hunk field too large"))?;
                let end = pos
                    .checked_add(field_len)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| msg("grpc transport: truncated hunk"))?;
                if field == 1 {
                    payload.extend_from_slice(&message[pos..end]);
                }
                pos = end;
            }
            5 => {
                pos = pos
                    .checked_add(4)
                    .filter(|end| *end <= message.len())
                    .ok_or_else(|| msg("grpc transport: truncated hunk"))?;
            }
            _ => return Err(msg("grpc transport: invalid hunk wire type")),
        }
    }
    Ok(Some(payload))
}

pub(crate) async fn h2_client(
    stream: BoxStream,
    idle_timeout: &str,
    ping_timeout: &str,
) -> Result<h2::client::SendRequest<bytes::Bytes>, CoreError> {
    h2_client_with_timeout(
        stream,
        idle_timeout,
        ping_timeout,
        std::time::Duration::from_secs(15),
    )
    .await
}

async fn h2_client_with_timeout(
    stream: BoxStream,
    idle_timeout: &str,
    ping_timeout: &str,
    handshake_timeout: std::time::Duration,
) -> Result<h2::client::SendRequest<bytes::Bytes>, CoreError> {
    // C-TR-2: bound the h2 handshake (server SETTINGS) by
    // the official TCPTimeout; a peer that stalls after
    // TLS otherwise hangs the dial forever (grpc-go
    // MinConnectTimeout bounds the same phase upstream).
    let (send_request, connection) =
        tokio::time::timeout(handshake_timeout, h2::client::handshake(stream))
            .await
            .map_err(|_| msg("http2 handshake timeout"))?
            .map_err(|e| msg(format!("http2 handshake: {e}")))?;
    let mut connection = connection;
    let mut ping_pong = connection.ping_pong();
    if idle_timeout.is_empty() {
        // The h2 handshake only sends the client preface;
        // neither it nor ready() waits for the server
        // SETTINGS. A PING ack proves the peer is actually
        // speaking h2 (grpc-go MinConnectTimeout bounds
        // the same establishment phase); without it a
        // stalled peer hangs the first stream forever.
        // With idle_timeout set, the keepalive loop below
        // owns ping_pong and bounds stalls instead.
        if let Some(mut probe) = ping_pong.take() {
            let driver = runtime::spawn_scoped(async move {
                let _ = connection.await;
            });
            let result =
                tokio::time::timeout(handshake_timeout, probe.ping(h2::Ping::opaque())).await;
            match result {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(msg(format!("http2 handshake: {e}"))),
                Err(_) => {
                    driver.abort();
                    return Err(msg("http2 handshake timeout"));
                }
            }
            return Ok(send_request);
        }
    }
    if !idle_timeout.is_empty() {
        // keepalive.ClientParameters approximation: PING every
        // idle_timeout, close if no ack within ping_timeout.
        let idle = option::parse_duration(idle_timeout)
            .ok_or_else(|| msg("transport: invalid idle_timeout"))?;
        let ping_timeout = if ping_timeout.is_empty() {
            std::time::Duration::from_secs(20)
        } else {
            option::parse_duration(ping_timeout)
                .ok_or_else(|| msg("transport: invalid ping_timeout"))?
        };
        runtime::spawn_scoped(async move {
            let mut ping_pong = match ping_pong {
                Some(pp) => pp,
                None => {
                    let _ = connection.await;
                    return;
                }
            };
            loop {
                tokio::select! {
                    result = &mut connection => {
                        let _ = result;
                        break;
                    }
                    _ = tokio::time::sleep(idle) => {
                        let ping = h2::Ping::opaque();
                        match tokio::time::timeout(ping_timeout, ping_pong.ping(ping)).await {
                            Ok(Ok(_)) => continue,
                            _ => break,
                        }
                    }
                }
            }
        });
    } else {
        runtime::spawn_scoped(async move {
            let _ = connection.await;
        });
    }
    Ok(send_request)
}

/// transport/v2raygrpc client: POST /<service_name>/Tun.
/// C-TR-3: official has no GunService default — an empty
/// service_name stays empty (custom_name.go TunCustomName
/// builds "/" + name + "/Tun", i.e. "//Tun"), and the
/// server registers the empty name the same way.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
/// custom_name.go: "/" + name + "/Tun", empty name included.
pub(crate) fn grpc_path(service_name: &str) -> String {
    format!("/{service_name}/Tun")
}

pub async fn grpc_wrap(
    stream: BoxStream,
    service_name: &str,
    idle_timeout: &str,
    ping_timeout: &str,
    permit_without_stream: bool,
    authority: &str,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        grpc_wrap_inner(
            stream,
            service_name,
            idle_timeout,
            ping_timeout,
            permit_without_stream,
            authority,
        )
        .await?,
        underlay_fd,
    ))
}

async fn grpc_wrap_inner(
    stream: BoxStream,
    service_name: &str,
    idle_timeout: &str,
    ping_timeout: &str,
    permit_without_stream: bool,
    authority: &str,
) -> Result<BoxStream, CoreError> {
    let _ = permit_without_stream; // keepalive without stream: ping loop runs regardless
    let mut send_request = h2_client(stream, idle_timeout, ping_timeout).await?;
    let uri = format!("https://{authority}{}", grpc_path(service_name));
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|e| msg(format!("grpc transport: {e}")))?;
    let (response, send_stream) = send_request
        .send_request(request, false)
        .map_err(|e| msg(format!("grpc transport: {e}")))?;
    // Do not await response headers before uploading: the
    // official grpc server sends headers only after the first
    // request message (verified vs 1.15.0-beta.1), so awaiting
    // here deadlocks. Bridge upload immediately and resolve
    // the response in the download pump.
    Ok(h2_bridge_grpc(send_stream, response))
}

/// Headers legal on an HTTP/2 request. Subscription http
/// transports routinely carry HTTP/1.1 connection-specific
/// headers (classic Clash http-opts: `Connection: keep-alive`);
/// Go's http2 transport strips them silently, while the h2
/// crate rejects the whole request as "malformed headers".
/// Drop connection-specific fields (RFC 9113 §8.2.2), `Host`
/// (carried by :authority) and `TE` values other than
/// `trailers`, matching Go. Invalid names/values are dropped
/// for the same reason: one junk header must not kill the node.
pub use common::sanitize_h2_headers;

/// transport/v2rayhttp client: HTTP/2 request, method default PUT.
#[allow(clippy::too_many_arguments)]
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn http_wrap(
    stream: BoxStream,
    hosts: &[String],
    path: &str,
    method: &str,
    headers: &[(String, String)],
    idle_timeout: &str,
    ping_timeout: &str,
    authority: &str,
    tls_enabled: bool,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        http_wrap_inner(
            stream,
            hosts,
            path,
            method,
            headers,
            idle_timeout,
            ping_timeout,
            authority,
            tls_enabled,
        )
        .await?,
        underlay_fd,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn http_wrap_inner(
    stream: BoxStream,
    hosts: &[String],
    path: &str,
    method: &str,
    headers: &[(String, String)],
    idle_timeout: &str,
    ping_timeout: &str,
    authority: &str,
    tls_enabled: bool,
) -> Result<BoxStream, CoreError> {
    // Official v2rayhttp NewClient: no TLS = HTTP/1.1 conn
    // (request head + raw body, 200 response head stripped);
    // TLS = HTTP/2. Default host with TLS is www.example.com,
    // without TLS the server address (authority here).
    let host = if hosts.is_empty() {
        if tls_enabled {
            "www.example.com".to_string()
        } else {
            authority.to_string()
        }
    } else {
        hosts[(random_bytes(1)[0] as usize) % hosts.len()].clone()
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let method = if method.is_empty() { "PUT" } else { method };
    if !tls_enabled {
        // HTTP1Conn: request head is written with the first
        // payload write and the 200 response head is stripped
        // on first read (lazy both ways, official conn.go);
        // eagerly waiting for the response would deadlock
        // against servers that answer after the first bytes.
        let mut req = format!("{method} {path} HTTP/1.1\r\n");
        let mut has_host = false;
        for (key, value) in headers {
            if key.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            req.push_str(&format!("{key}: {value}\r\n"));
        }
        if !has_host {
            req.push_str(&format!("Host: {host}\r\n"));
        }
        req.push_str("\r\n");
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
        let (mut rd, mut wr) = tokio::io::split(stream);
        runtime::spawn_scoped(async move {
            let mut buf = [0u8; 16 * 1024];
            let mut head_pending = Some(req.into_bytes());
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(head) = head_pending.take() {
                            if wr.write_all(&head).await.is_err() {
                                break;
                            }
                        }
                        if wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            // Even with no payload, a half-close must surface
            // the request so the server can answer/close.
            if let Some(head) = head_pending.take() {
                let _ = wr.write_all(&head).await;
            }
            let _ = wr.shutdown().await;
        });
        runtime::spawn_scoped(async move {
            // Strip the response head (must be 200).
            let mut pending: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 16 * 1024];
            let leftover = loop {
                if let Some(pos) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&pending[..pos + 4]).into_owned();
                    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
                        let _ = app_wr.shutdown().await;
                        return;
                    }
                    break pending.split_off(pos + 4);
                }
                if pending.len() > 64 * 1024 {
                    let _ = app_wr.shutdown().await;
                    return;
                }
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => {
                        let _ = app_wr.shutdown().await;
                        return;
                    }
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            };
            if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
                return;
            }
            let _ = tokio::io::copy(&mut rd, &mut app_wr).await;
            let _ = app_wr.shutdown().await;
        });
        return Ok(Box::pin(app));
    }
    let mut send_request = h2_client(stream, idle_timeout, ping_timeout).await?;
    let mut builder = http::Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"));
    for (k, v) in sanitize_h2_headers(headers) {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let request = builder
        .body(())
        .map_err(|e| msg(format!("http transport: {e}")))?;
    let (response, send_stream) = send_request
        .send_request(request, false)
        .map_err(|e| msg(format!("http transport: {e}")))?;
    let response = response
        .await
        .map_err(|e| msg(format!("http transport: {e}")))?;
    if !response.status().is_success() {
        return Err(msg(format!(
            "http transport: unexpected status {}",
            response.status()
        )));
    }
    Ok(h2_bridge(send_stream, response.into_body(), false))
}

/// Handler for one accepted h2 transport stream (grpc Tun /
/// http request body) as a duplex proxy stream. Second
/// argument is the X-Forwarded-For source override (F-TR1,
/// official badhttp.SourceAddress / grpc metadata): port 0
/// means keep the TCP peer port.
pub type H2StreamHandler = std::sync::Arc<
    dyn Fn(
            BoxStream,
            Option<std::net::SocketAddr>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// badhttp.ForwardedSource: first valid IP in
/// X-Forwarded-For wins.
pub fn forwarded_source_first(values: &[&str]) -> Option<std::net::SocketAddr> {
    for value in values {
        for part in value.split(',') {
            if let Ok(ip) = part.trim().parse::<std::net::IpAddr>() {
                return Some(std::net::SocketAddr::new(ip, 0));
            }
        }
    }
    None
}

/// v2raygrpc server.go: last valid X-Forwarded-For entry
/// wins, entries may carry a port (ParseSocksaddr).
pub fn forwarded_source_last(values: &[&str]) -> Option<std::net::SocketAddr> {
    let mut source = None;
    for value in values {
        for part in value.split(',') {
            let part = part.trim();
            if let Ok(addr) = part.parse::<std::net::SocketAddr>() {
                source = Some(addr);
            } else if let Ok(ip) = part.parse::<std::net::IpAddr>() {
                source = Some(std::net::SocketAddr::new(ip, 0));
            }
        }
    }
    source
}

/// transport/v2raygrpc server: h2 POST /<service_name>/Tun,
/// Hunk framing both ways, grpc-status trailer at end. Every
/// Tun stream on the pooled h2 connection is handed to
/// `handler` as its own proxy connection (official
/// transport/v2raygrpc server.go).
/// Server keepalive (F-TR2): grpc KeepaliveParams{Time:
/// idle, Timeout: ping} / http IdleTimeout. PING every
/// idle_timeout; no ack within ping_timeout (default 20s,
/// grpc-go) signals the accept loop to close. Without
/// permit_without_stream, idle periods with no active
/// stream do not ping (grpc-go ServerParameters).
fn spawn_h2_server_keepalive(
    ping_pong: Option<h2::PingPong>,
    idle_timeout: &str,
    ping_timeout: &str,
    permit_without_stream: bool,
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> Result<Option<tokio::sync::oneshot::Receiver<()>>, CoreError> {
    if idle_timeout.is_empty() {
        return Ok(None);
    }
    let idle = option::parse_duration(idle_timeout)
        .ok_or_else(|| msg("transport: invalid idle_timeout"))?;
    if idle.is_zero() {
        return Ok(None);
    }
    let ping_timeout = if ping_timeout.is_empty() {
        std::time::Duration::from_secs(20)
    } else {
        option::parse_duration(ping_timeout)
            .ok_or_else(|| msg("transport: invalid ping_timeout"))?
    };
    let Some(mut ping_pong) = ping_pong else {
        return Ok(None);
    };
    let (dead_tx, dead_rx) = tokio::sync::oneshot::channel();
    runtime::spawn_scoped(async move {
        loop {
            tokio::time::sleep(idle).await;
            if !permit_without_stream && active.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                continue;
            }
            match tokio::time::timeout(ping_timeout, ping_pong.ping(h2::Ping::opaque())).await {
                Ok(Ok(_)) => continue,
                _ => {
                    let _ = dead_tx.send(());
                    return;
                }
            }
        }
    });
    Ok(Some(dead_rx))
}

pub async fn grpc_serve(
    stream: BoxStream,
    service_name: &str,
    idle_timeout: &str,
    ping_timeout: &str,
    permit_without_stream: bool,
    handler: H2StreamHandler,
) -> Result<(), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let expected = grpc_path(service_name);
    let mut connection = h2::server::handshake(stream)
        .await
        .map_err(|e| msg(format!("grpc transport server handshake: {e}")))?;
    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut dead = spawn_h2_server_keepalive(
        connection.ping_pong(),
        idle_timeout,
        ping_timeout,
        permit_without_stream,
        active.clone(),
    )?;
    loop {
        let accepted = match &mut dead {
            Some(dead) => {
                tokio::select! {
                    accepted = connection.accept() => accepted,
                    _ = dead => return Ok(()),
                }
            }
            None => connection.accept().await,
        };
        let Some(accepted) = accepted else { break };
        let (request, mut respond) =
            accepted.map_err(|e| msg(format!("grpc transport server accept: {e}")))?;
        if request.method() != http::Method::POST || request.uri().path() != expected {
            let response = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .body(())
                .unwrap();
            let _ = respond.send_response(response, true);
            continue;
        }
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let send_stream = respond
            .send_response(response, false)
            .map_err(|e| msg(format!("grpc transport server response: {e}")))?;
        let xff: Vec<&str> = request
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        let source = forwarded_source_last(&xff);
        let bridged = h2_bridge_trailers(send_stream, request.into_body(), true, true);
        let handler = handler.clone();
        let bridged = common::preserve_raw_fd(bridged, underlay_fd);
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active = active.clone();
        runtime::spawn_scoped(async move {
            handler(bridged, source).await;
            active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
    Ok(())
}

/// transport/v2rayhttp server: h2 request (method default PUT,
/// path default /), raw body both ways; every request stream
/// on the pooled connection goes to `handler`.
#[allow(clippy::too_many_arguments)]
pub async fn http_serve(
    stream: BoxStream,
    hosts: &[String],
    path: &str,
    method: &str,
    headers: &[(String, String)],
    idle_timeout: &str,
    ping_timeout: &str,
    handler: H2StreamHandler,
) -> Result<(), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let expected_path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    // Official ServeHTTP: empty method accepts any method,
    // path is a prefix match, host compares the full Host
    // header (including port).
    let expected_method = method;
    let mut connection = h2::server::handshake(stream)
        .await
        .map_err(|e| msg(format!("http transport server handshake: {e}")))?;
    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // http IdleTimeout pings regardless of streams.
    let mut dead = spawn_h2_server_keepalive(
        connection.ping_pong(),
        idle_timeout,
        ping_timeout,
        true,
        active.clone(),
    )?;
    loop {
        let accepted = match &mut dead {
            Some(dead) => {
                tokio::select! {
                    accepted = connection.accept() => accepted,
                    _ = dead => return Ok(()),
                }
            }
            None => connection.accept().await,
        };
        let Some(accepted) = accepted else { break };
        let (request, mut respond) =
            accepted.map_err(|e| msg(format!("http transport server accept: {e}")))?;
        let host_ok = hosts.is_empty()
            || request
                .uri()
                .authority()
                .is_some_and(|a| hosts.iter().any(|h| h == a.as_str()));
        if (!expected_method.is_empty() && request.method().as_str() != expected_method)
            || !request.uri().path().starts_with(&expected_path)
            || !host_ok
        {
            let response = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .body(())
                .unwrap();
            let _ = respond.send_response(response, true);
            continue;
        }
        let mut builder = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("cache-control", "no-store");
        for (key, value) in sanitize_h2_headers(headers) {
            builder = builder.header(key.as_str(), value.as_str());
        }
        let response = builder.body(()).unwrap();
        let send_stream = respond
            .send_response(response, false)
            .map_err(|e| msg(format!("http transport server response: {e}")))?;
        let xff: Vec<&str> = request
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        let source = forwarded_source_first(&xff);
        let bridged = h2_bridge(send_stream, request.into_body(), false);
        let handler = handler.clone();
        let bridged = common::preserve_raw_fd(bridged, underlay_fd);
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active = active.clone();
        runtime::spawn_scoped(async move {
            handler(bridged, source).await;
            active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
    Ok(())
}

/// transport/v2rayquic client: QUIC connection (ALPN h3 default),
/// one bidirectional stream per dial. Called by the engine with a
/// resolved server address since QUIC needs UDP, not the TCP
/// stream. Pooling deviation: fresh connection per dial.
pub async fn quic_transport_dial(
    addr: std::net::SocketAddr,
    tls: Option<&TlsOptions>,
    server: &str,
    packet: Option<adapter::PacketConn>,
) -> Result<BoxStream, CoreError> {
    let mut tls = tls.cloned().unwrap_or_default();
    tls.enabled = true;
    if tls.alpn.is_empty() {
        tls.alpn = vec!["h3".to_string()];
    }
    let config = tls::tls::tls_client_config(&tls, server, Some(&[&rustls::version::TLS13]))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(config)
            .map_err(|e| msg(format!("quic transport tls: {e}")))?,
    ));
    // C-QUIC-3: official v2rayquic sets
    // DisablePathMTUDiscovery = !IsLinux && !IsWindows
    // (client.go/server.go); quinn enables MTU discovery
    // by default on every platform.
    if !cfg!(any(target_os = "linux", target_os = "windows")) {
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.mtu_discovery_config(None);
        client_config.transport_config(Arc::new(transport_config));
    }
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let mut endpoint = match packet {
        Some(packet) => {
            let runtime =
                quinn::default_runtime().ok_or_else(|| msg("quic transport: no runtime"))?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                std::sync::Arc::new(quic::quic::PacketConnSocket::new(packet, bind)),
                runtime,
            )
            .map_err(|e| msg(format!("quic transport: {e}")))?
        }
        None => {
            // Endpoint::client would create its own unprotected
            // UDP socket (loops into TUN); supply a factory socket.
            let runtime =
                quinn::default_runtime().ok_or_else(|| msg("quic transport: no runtime"))?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                std::sync::Arc::new(quic::quic::UdpSocketWrapper::new(std::sync::Arc::new(
                    net::bind_udp(bind).await?,
                ))),
                runtime,
            )
            .map_err(|e| msg(format!("quic transport: {e}")))?
        }
    };
    endpoint.set_default_client_config(client_config);
    let server_name = tls
        .server_name
        .clone()
        .unwrap_or_else(|| server.to_string());
    // C-QUIC-3: bound the QUIC handshake by the TLS
    // handshake timeout (official default TCPTimeout);
    // quinn has no handshake deadline by default, so a
    // silent peer hung the dial forever.
    let handshake_timeout = common::resolve_tls_handshake_timeout(Some(&tls.handshake_timeout))
        .unwrap_or(std::time::Duration::from_secs(15));
    let connection = tokio::time::timeout(
        handshake_timeout,
        endpoint
            .connect(addr, &server_name)
            .map_err(|e| msg(format!("quic transport: {e}")))?,
    )
    .await
    .map_err(|_| msg("quic transport: handshake timeout"))?
    .map_err(|e| msg(format!("quic transport connect: {e}")))?;
    let (send, recv) = connection
        .open_bi()
        .await
        .map_err(|e| msg(format!("quic transport open stream: {e}")))?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let mut send = send;
    let mut recv = recv;
    runtime::spawn_scoped(async move {
        let _ = tokio::io::copy(&mut app_rd, &mut send).await;
        let _ = send.finish();
        // Keep endpoint/connection alive until upload ends.
        drop(connection);
        drop(endpoint);
    });
    runtime::spawn_scoped(async move {
        let _ = tokio::io::copy(&mut recv, &mut app_wr).await;
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

use std::sync::Arc;

/// Layer tls + transport like official outbound constructors.
/// QUIC transport cannot layer over a TCP stream; the engine
/// intercepts it before dialing TCP.
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn wrap_tls_transport(
    stream: BoxStream,
    tls: Option<&TlsOptions>,
    transport: Option<&Transport>,
    server: &str,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        wrap_tls_transport_inner(stream, tls, transport, server).await?,
        underlay_fd,
    ))
}

/// C-TR-1: negotiated ALPN vs transport requirement.
pub(crate) fn check_transport_alpn(
    transport: &Transport,
    negotiated: Option<&str>,
) -> Result<(), CoreError> {
    let Some(alpn) = negotiated else {
        return Ok(());
    };
    let required: Option<&str> = match transport {
        Transport::Grpc { .. } | Transport::Http { .. } => Some("h2"),
        Transport::WebSocket { .. } | Transport::HttpUpgrade { .. } => Some("http/1.1"),
        Transport::Quic | Transport::XHttp(_) => None,
    };
    if let Some(required) = required {
        if alpn != required {
            return Err(msg(format!(
                "transport ALPN mismatch: negotiated {alpn:?}, transport requires {required:?}"
            )));
        }
    }
    Ok(())
}

async fn wrap_tls_transport_inner(
    mut stream: BoxStream,
    tls: Option<&TlsOptions>,
    transport: Option<&Transport>,
    server: &str,
) -> Result<BoxStream, CoreError> {
    // xhttp HTTP version from the configured TLS
    // (transport/v2rayxhttp/client.go decideHTTPVersion).
    // ALPN exactly ["h3"] is QUIC: it cannot layer over this
    // TCP stream, the engine dials UDP instead (like the
    // quic transport below).
    let xhttp_decided = match transport {
        Some(Transport::XHttp(_)) => Some(crate::xhttp::decide_http_version(tls)?),
        _ => None,
    };
    if xhttp_decided == Some(crate::xhttp::XHttpVersion::H3) {
        return Err(msg(
            "xhttp h3 transport: requires UDP dial (engine path), not TCP layering",
        ));
    }
    // Default ALPN per transport (official NewClient calls).
    let mut tls_owned: Option<TlsOptions> = None;
    if let (Some(t), Some(tr)) = (tls, transport) {
        if t.enabled && t.alpn.is_empty() {
            let default_alpn: &[&str] = match tr {
                Transport::Grpc { .. } | Transport::Http { .. } => &["h2"],
                Transport::HttpUpgrade { .. } | Transport::WebSocket { .. } => &["http/1.1"],
                Transport::Quic => &["h3"],
                // xhttp decided h2 with empty ALPN offers
                // ["h2", "http/1.1"] (client.go); decided h1
                // here means no TLS or ALPN ["http/1.1"], the
                // latter never reaches the empty-ALPN branch.
                Transport::XHttp(_) => &["h2", "http/1.1"],
            };
            if !default_alpn.is_empty() {
                let mut cloned = t.clone();
                cloned.alpn = default_alpn.iter().map(|s| s.to_string()).collect();
                tls_owned = Some(cloned);
            }
        }
    }
    let tls = tls_owned.as_ref().or(tls);
    let mut negotiated_alpn: Option<String> = None;
    if let Some(tls) = tls.filter(|t| t.enabled) {
        let (wrapped, alpn) = tls_wrap_alpn(stream, tls, server).await?;
        stream = wrapped;
        negotiated_alpn = alpn;
    }
    // C-TR-1: a negotiated ALPN that contradicts the
    // transport must fail the dial instead of speaking the
    // wrong protocol into the connection (Go http2 rejects
    // a non-h2 ALPN; an h2-negotiated websocket upgrade is
    // equally unusable). No ALPN selected by the server
    // keeps the historical proceed-anyway behavior.
    if let Some(transport) = transport {
        check_transport_alpn(transport, negotiated_alpn.as_deref())?;
    }
    if let Some(transport) = transport {
        let host = tls
            .and_then(|t| t.server_name.clone())
            .unwrap_or_else(|| server.to_string());
        stream = match transport {
            Transport::WebSocket {
                path,
                headers,
                max_early_data,
                early_data_header_name,
            } => {
                ws_wrap(
                    stream,
                    path.as_deref(),
                    headers,
                    *max_early_data,
                    early_data_header_name,
                    &host,
                )
                .await?
            }
            Transport::HttpUpgrade {
                host: upgrade_host,
                path,
                headers,
            } => httpupgrade_wrap(stream, upgrade_host, path, headers, &host).await?,
            Transport::Grpc {
                service_name,
                idle_timeout,
                ping_timeout,
                permit_without_stream,
            } => {
                grpc_wrap(
                    stream,
                    service_name,
                    idle_timeout,
                    ping_timeout,
                    *permit_without_stream,
                    &host,
                )
                .await?
            }
            Transport::Http {
                host: hosts,
                path,
                method,
                headers,
                idle_timeout,
                ping_timeout,
            } => {
                http_wrap(
                    stream,
                    hosts,
                    path,
                    method,
                    headers,
                    idle_timeout,
                    ping_timeout,
                    &host,
                    tls.is_some_and(|t| t.enabled),
                )
                .await?
            }
            Transport::XHttp(options) => {
                let version = crate::xhttp::effective_version(
                    xhttp_decided.unwrap_or(crate::xhttp::XHttpVersion::H1),
                    negotiated_alpn.as_deref(),
                )?;
                crate::xhttp::xhttp_wrap(stream, options, &host, version).await?
            }
            Transport::Quic => {
                return Err(msg(
                    "quic transport: requires UDP dial (engine path), not TCP layering",
                ))
            }
        };
    }
    Ok(stream)
}

#[cfg(test)]
mod upgrade_request_tests {
    use super::{
        encode_ws_frame_into, grpc_frame, grpc_unframe, http_wrap, parse_ws_header,
        sanitize_h2_headers, upgrade_request, ws_accept_key, ws_bridge, ws_server_bridge, ws_wrap,
        WsParseError, MAX_WS_FRAME,
    };

    #[test]
    fn h2_headers_drop_connection_specific() {
        // Classic Clash http-opts shape that made h2 reject the
        // request as "malformed headers" on real nodes.
        let headers = vec![
            ("Connection".to_string(), "keep-alive".to_string()),
            ("Keep-Alive".to_string(), "timeout=5".to_string()),
            ("Proxy-Connection".to_string(), "keep-alive".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Upgrade".to_string(), "h2c".to_string()),
            ("Host".to_string(), "cdn.example.com".to_string()),
            ("TE".to_string(), "gzip".to_string()),
            ("User-Agent".to_string(), "test".to_string()),
            ("Bad Name".to_string(), "x".to_string()),
        ];
        assert_eq!(
            sanitize_h2_headers(&headers),
            vec![("User-Agent".to_string(), "test".to_string())]
        );
        let trailers = vec![("te".to_string(), "trailers".to_string())];
        assert_eq!(sanitize_h2_headers(&trailers), trailers);
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn host_header_replaces_dial_host() {
        let headers = vec![
            ("Host".to_string(), "cdn.example.com".to_string()),
            ("X-Test".to_string(), "1".to_string()),
        ];
        let req = upgrade_request("/", "203.0.113.1", &headers, &[]).unwrap();
        assert_eq!(req.matches("Host:").count(), 1);
        assert!(req.contains("Host: cdn.example.com\r\n"));
        assert!(req.contains("X-Test: 1\r\n"));
    }

    #[test]
    fn upgrade_request_rejects_crlf_injection() {
        // C-TR-5: subscription-controlled path/host/headers
        // must not inject request lines.
        let bad_headers = vec![("X-Test".to_string(), "ok\r\nInjected: evil".to_string())];
        assert!(upgrade_request("/", "example.com", &bad_headers, &[]).is_err());
        let bad_name = vec![("X Test".to_string(), "ok".to_string())];
        assert!(upgrade_request("/", "example.com", &bad_name, &[]).is_err());
        assert!(upgrade_request("/ws\r\nInjected: evil", "example.com", &[], &[]).is_err());
        assert!(upgrade_request("/", "example.com\r\nInjected: evil", &[], &[]).is_err());
        let host_inject = vec![(
            "Host".to_string(),
            "example.com\r\nInjected: evil".to_string(),
        )];
        assert!(upgrade_request("/", "example.com", &host_inject, &[]).is_err());
        assert!(upgrade_request("/ws?ed=abc", "example.com", &[], &[]).is_ok());
    }

    #[test]
    fn ws_frame_length_capped() {
        // Declared length above the cap is rejected from the
        // header alone, without buffering the payload.
        let mut buf = vec![0x82u8, 127];
        buf.extend_from_slice(&((MAX_WS_FRAME as u64 + 1).to_be_bytes()));
        assert_eq!(parse_ws_header(&buf, false), Err(WsParseError::Oversized));
        let mut buf = vec![0x82u8, 127];
        buf.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(parse_ws_header(&buf, false), Err(WsParseError::Oversized));
        // Fragmented / oversized control frames are malformed.
        assert_eq!(
            parse_ws_header(&[0x09, 0], false),
            Err(WsParseError::Malformed)
        );
        assert_eq!(
            parse_ws_header(&[0x89, 126, 0, 126], false),
            Err(WsParseError::Malformed)
        );
        // A normal ping header parses; payload follows it.
        let head = parse_ws_header(&[0x89u8, 2, b'h', b'i'], false)
            .unwrap()
            .unwrap();
        assert_eq!(head.opcode, 0x9);
        assert_eq!(head.header_len, 2);
        assert_eq!(head.payload_len, 2);
        // Incomplete headers need more bytes, not an error.
        assert_eq!(parse_ws_header(&[0x82], false).unwrap(), None);
        assert_eq!(parse_ws_header(&[0x82, 127, 0, 0], false).unwrap(), None);
        // F-TR3: unmasked client frame, RSV bits and
        // reserved opcodes reject; masked binary parses.
        assert_eq!(
            parse_ws_header(&[0x82, 0x01, b'x'], true),
            Err(WsParseError::Malformed)
        );
        assert_eq!(
            parse_ws_header(&[0xC2, 0x81, 0, 0, 0, 0, b'x'], true),
            Err(WsParseError::Malformed)
        );
        assert_eq!(
            parse_ws_header(&[0x83, 0x80, 0, 0, 0, 0], true),
            Err(WsParseError::Malformed)
        );
        let head = parse_ws_header(&[0x82, 0x81, 1, 2, 3, 4, b'x' ^ 1], true)
            .unwrap()
            .unwrap();
        assert!(head.fin && head.opcode == 0x2 && head.payload_len == 1);
    }

    #[test]
    fn ws_encode_into_reuses_scratch_and_masks() {
        let mut scratch = Vec::new();
        encode_ws_frame_into(&mut scratch, 0x2, b"hello", true).unwrap();
        let capacity = scratch.capacity();
        assert_eq!(scratch[0], 0x82);
        assert_eq!(scratch[1], 0x80 | 5);
        let mask = &scratch[2..6];
        let payload: Vec<u8> = scratch[6..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        assert_eq!(payload, b"hello");
        // Second encode reuses the same allocation.
        encode_ws_frame_into(&mut scratch, 0x9, b"hi", true).unwrap();
        assert_eq!(scratch.capacity(), capacity);
        assert_eq!(scratch.len(), 8);
        // Oversized payload is rejected by the budget.
        let big = vec![0u8; MAX_WS_FRAME + 1];
        assert!(encode_ws_frame_into(&mut scratch, 0x2, &big, true).is_err());
    }

    #[tokio::test]
    async fn ws_ping_answered_with_pong() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_bridge(Box::pin(client_side), Vec::new());
        // Server sends ping "hi" + binary "yo" (unmasked).
        server_side
            .write_all(&[0x89, 2, b'h', b'i', 0x82, 2, b'y', b'o'])
            .await
            .unwrap();
        // App receives only the data payload.
        let mut data = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(5), app.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, b"yo");
        // Server receives a masked pong echoing "hi".
        let mut frame = [0u8; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server_side.read_exact(&mut frame),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame[0], 0x8A);
        assert_eq!(frame[1], 0x80 | 2);
        let mask = &frame[2..6];
        let payload: Vec<u8> = frame[6..8]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        assert_eq!(payload, b"hi");
    }

    #[tokio::test]
    async fn ws_close_sends_close_frame() {
        // C-TR-4: closing the app stream sends a masked
        // StatusNormalClosure (1000) close frame before FIN,
        // like official WebsocketConn.Close.
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_bridge(Box::pin(client_side), Vec::new());
        app.shutdown().await.unwrap();
        let mut frame = [0u8; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server_side.read_exact(&mut frame),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame[0], 0x88, "close opcode");
        assert_eq!(frame[1], 0x80 | 2, "masked, 2-byte payload");
        let mask = &frame[2..6];
        let payload: Vec<u8> = frame[6..8]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        assert_eq!(payload, 1000u16.to_be_bytes());
    }

    #[tokio::test]
    async fn ws_oversized_frame_closes_connection() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_bridge(Box::pin(client_side), Vec::new());
        let mut header = vec![0x82u8, 127];
        header.extend_from_slice(&((MAX_WS_FRAME as u64 + 1).to_be_bytes()));
        server_side.write_all(&header).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), app.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "oversized frame must end the app stream");
    }

    #[tokio::test]
    async fn ws_app_close_cancels_reader() {
        // App write side closes while the peer stays open and
        // silent: the reader must be cancelled so the app
        // read side sees EOF promptly instead of parking on
        // the socket forever.
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_bridge(Box::pin(client_side), Vec::new());
        app.shutdown().await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), app.read(&mut buf))
            .await
            .expect("reader must be cancelled by writer exit")
            .unwrap();
        assert_eq!(n, 0);
        // Peer still receives the normal-closure frame.
        let mut frame = [0u8; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server_side.read_exact(&mut frame),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame[0], 0x88);
    }

    #[tokio::test]
    async fn ws_peer_close_echoed_then_eof() {
        // Peer close: echo is queued and sent before the app
        // read side ends; cancellation must not pre-empt it.
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_bridge(Box::pin(client_side), Vec::new());
        server_side.write_all(&[0x88, 2, 0x03, 0xE8]).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), app.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        let mut frame = [0u8; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server_side.read_exact(&mut frame),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame[0], 0x88, "close echo opcode");
        let mask = &frame[2..6];
        let payload: Vec<u8> = frame[6..8]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        assert_eq!(payload, 1000u16.to_be_bytes());
    }

    #[tokio::test]
    async fn ws_peer_failure_cancels_writer() {
        // Oversized peer frame: counted, app read ends, and
        // the writer direction is torn down too (app writes
        // start failing instead of being buffered forever).
        let before = common::frame_stats().ws_oversized_frame;
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_bridge(Box::pin(client_side), Vec::new());
        let mut header = vec![0x82u8, 127];
        header.extend_from_slice(&((MAX_WS_FRAME as u64 + 1).to_be_bytes()));
        server_side.write_all(&header).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), app.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        assert!(common::frame_stats().ws_oversized_frame > before);
        let write_failed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if app.write_all(&[1u8]).await.is_err() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(write_failed.is_ok(), "writer must be cancelled");
    }

    #[tokio::test]
    async fn ws_idle_relay_stays_parked_then_flows() {
        // Idle: no spurious EOF/data and no periodic wakeup
        // traffic; the relay still delivers after the idle
        // period. (Absence of a timer is by construction:
        // both pumps select only on I/O + cancellation.)
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_bridge(Box::pin(client_side), Vec::new());
        let mut buf = [0u8; 2];
        let idle =
            tokio::time::timeout(std::time::Duration::from_millis(150), app.read(&mut buf)).await;
        assert!(idle.is_err(), "idle relay must not produce EOF/data");
        server_side.write_all(&[0x82, 2, b'y', b'o']).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), app.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"yo");
    }

    #[tokio::test]
    async fn ws_server_relay_unmasked_and_cancels() {
        // Server side shares the relay: early data first,
        // unmasked binary/pong out, and app close cancels
        // the reader (app read EOF) while the peer is silent.
        let (mut peer, server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_server_bridge(Box::pin(server_side), b"early".to_vec());
        let mut data = [0u8; 5];
        app.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"early");
        // Masked client ping "hi" (mask 01 02 03 04).
        peer.write_all(&[0x89, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2])
            .await
            .unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            peer.read_exact(&mut pong),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(pong, [0x8A, 2, b'h', b'i'], "unmasked pong");
        // App write becomes an unmasked binary frame.
        app.write_all(b"yo").await.unwrap();
        let mut frame = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            peer.read_exact(&mut frame),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame, [0x82, 2, b'y', b'o']);
        app.shutdown().await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), app.read(&mut buf))
            .await
            .expect("server reader must be cancelled by writer exit")
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn ws_accept_key_rfc6455_vector() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn grpc_unframe_caps_and_skips_unknown_fields() {
        // Declared length above the 4 MiB cap errors from the
        // header alone.
        let mut pending = vec![0u8];
        pending.extend_from_slice(&((4 * 1024 * 1024 + 1) as u32).to_be_bytes());
        assert!(grpc_unframe(&mut pending).is_err());
        // Compressed flag is rejected.
        let mut pending = grpc_frame(b"hi").to_vec();
        pending[0] = 1;
        assert!(grpc_unframe(&mut pending).is_err());
        // Unknown protobuf fields are skipped, field 1 kept.
        let mut message = vec![0x10u8, 0x2a]; // field 2 varint 42
        message.extend_from_slice(&[0x0a, 2, b'h', b'i']);
        let mut pending = vec![0u8];
        pending.extend_from_slice(&(message.len() as u32).to_be_bytes());
        pending.extend_from_slice(&message);
        assert_eq!(grpc_unframe(&mut pending).unwrap(), Some(b"hi".to_vec()));
        // Overlong varint errors instead of panicking.
        let mut pending = vec![0u8, 0, 0, 0, 11, 0x0a];
        pending.extend_from_slice(&[0xff; 10]);
        assert!(grpc_unframe(&mut pending).is_err());
    }

    #[tokio::test]
    async fn ws_early_data_appends_to_path_by_default() {
        // Official: empty early_data_header_name appends the
        // base64url first write to the request path.
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_wrap(
            Box::pin(client_side),
            Some("/ws"),
            &[],
            1024,
            "",
            "example.com",
        )
        .await
        .unwrap();
        // C-TR-6: the first write drives the handshake and
        // completes only once it succeeds (official Write),
        // so it runs concurrently with the server side here.
        let write = tokio::spawn(async move {
            app.write_all(b"hello").await.unwrap();
            app
        });
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                server_side.read(&mut chunk),
            )
            .await
            .unwrap()
            .unwrap();
            request.extend_from_slice(&chunk[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8_lossy(&request).into_owned();
        assert!(
            request.starts_with(&format!(
                "GET /ws{} HTTP/1.1",
                super::base64_url_encode(b"hello")
            )),
            "unexpected request: {request}"
        );
        assert!(!request.contains("Sec-WebSocket-Protocol"));
        // Answer with a correct Accept; app stream stays open.
        let key = request
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap()
            .trim()
            .to_string();
        server_side
            .write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    ws_accept_key(&key)
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        server_side.write_all(&[0x82, 2, b'y', b'o']).await.unwrap();
        let mut app = write.await.unwrap();
        let mut data = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(5), app.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, b"yo");
    }

    #[tokio::test]
    async fn ws_early_handshake_error_returns_to_writer() {
        // C-TR-6: handshake failure surfaces from the first
        // write (official Write), not a silent EOF; a huge
        // max_early_data does not preallocate.
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = ws_wrap(
            Box::pin(client_side),
            Some("/ws"),
            &[],
            u32::MAX,
            "",
            "example.com",
        )
        .await
        .unwrap();
        let write = tokio::spawn(async move { app.write_all(b"hello").await });
        // Reject the upgrade.
        let mut chunk = [0u8; 4096];
        let mut request = Vec::new();
        loop {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                server_side.read(&mut chunk),
            )
            .await
            .unwrap()
            .unwrap();
            request.extend_from_slice(&chunk[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        server_side
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(5), write)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("403"), "{err}");
    }

    #[tokio::test]
    async fn http_transport_plaintext_is_http1() {
        let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
        let mut app = http_wrap(
            Box::pin(client_side),
            &[],
            "/path",
            "",
            &[],
            "",
            "",
            "203.0.113.1:80",
            false,
        )
        .await
        .unwrap();
        app.write_all(b"ping").await.unwrap();
        let mut request = [0u8; 256];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server_side.read(&mut request),
        )
        .await
        .unwrap()
        .unwrap();
        let request = String::from_utf8_lossy(&request[..n]).into_owned();
        assert!(request.starts_with("PUT /path HTTP/1.1\r\n"), "{request}");
        assert!(request.contains("Host: 203.0.113.1:80\r\n"), "{request}");
        assert!(request.ends_with("ping"), "{request}");
        server_side
            .write_all(b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\npong")
            .await
            .unwrap();
        let mut data = [0u8; 4];
        tokio::time::timeout(std::time::Duration::from_secs(5), app.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, b"pong");
    }
}

#[cfg(test)]
mod grpc_path_tests {
    #[test]
    fn empty_service_name_stays_empty() {
        // C-TR-3: official custom_name.go builds
        // "/" + name + "/Tun" with no GunService default.
        assert_eq!(super::grpc_path(""), "//Tun");
        assert_eq!(super::grpc_path("GunService"), "/GunService/Tun");
        assert_eq!(super::grpc_path("custom"), "/custom/Tun");
    }
}

#[cfg(test)]
mod h2_timeout_tests {
    #[tokio::test]
    async fn h2_handshake_times_out_on_stalled_peer() {
        // C-TR-2: peer never sends SETTINGS.
        let (client_side, _server_side) = tokio::io::duplex(64 * 1024);
        let err = super::h2_client_with_timeout(
            Box::pin(client_side),
            "",
            "",
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("handshake timeout"), "{err}");
    }
}

#[cfg(test)]
mod alpn_tests {
    use super::check_transport_alpn;
    use option::Transport;

    #[test]
    fn negotiated_alpn_must_match_transport() {
        // C-TR-1.
        let grpc = Transport::Grpc {
            service_name: String::new(),
            idle_timeout: String::new(),
            ping_timeout: String::new(),
            permit_without_stream: false,
        };
        assert!(check_transport_alpn(&grpc, Some("h2")).is_ok());
        assert!(check_transport_alpn(&grpc, Some("http/1.1")).is_err());
        assert!(check_transport_alpn(&grpc, None).is_ok());
        let ws = Transport::WebSocket {
            path: None,
            headers: Vec::new(),
            max_early_data: 0,
            early_data_header_name: String::new(),
        };
        assert!(check_transport_alpn(&ws, Some("http/1.1")).is_ok());
        assert!(check_transport_alpn(&ws, Some("h2")).is_err());
        assert!(check_transport_alpn(&ws, None).is_ok());
    }
}
