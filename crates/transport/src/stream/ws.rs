//! Split from `stream.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

pub(crate) async fn ws_handshake(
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
pub(crate) const MAX_WS_FRAME: usize = 4 * 1024 * 1024;

/// WebSocket frame budget: the payload cap above, plus a
/// buffered cap of one maximal frame, its largest header
/// (2 + 8 length + 4 mask) and one read chunk of coalesced
/// bytes beyond an incomplete frame — the bound the reader
/// already had implicitly, now checked before extending.
pub(crate) const WS_FRAME_BUDGET: FrameBudget =
    FrameBudget::new(MAX_WS_FRAME, MAX_WS_FRAME + 14 + 16 * 1024);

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
pub(crate) fn ws_pump(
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
                0x0..=0x2 if !deliver => {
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
pub(crate) fn ws_bridge(stream: BoxStream, leftover: Vec<u8>) -> BoxStream {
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

pub(crate) async fn ws_wrap_inner(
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
pub(crate) type EarlyHandshake =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxStream, CoreError>> + Send>>;

pub(crate) struct EarlyWsStream {
    pub(crate) stream: Option<BoxStream>,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) host: String,
    pub(crate) early_header: String,
    pub(crate) max_early_data: usize,
    pub(crate) handshake: Option<EarlyHandshake>,
    pub(crate) app: Option<BoxStream>,
    /// First-write bytes beyond max_early_data, written to
    /// the bridge once the handshake completes.
    pub(crate) late_data: Vec<u8>,
    pub(crate) late_sent: usize,
    /// Length of the first write, reported only once the
    /// handshake it triggered completes (official Write
    /// returns the handshake error).
    pub(crate) first_write_len: Option<usize>,
    pub(crate) error: Option<String>,
    pub(crate) read_waker: Option<std::task::Waker>,
}

impl EarlyWsStream {
    /// Poll the handshake; on success install the bridge
    /// app stream. Returns Err once, then the stored error.
    pub(crate) fn poll_handshake(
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

    pub(crate) fn start_handshake(&mut self, first_write: &[u8]) {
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
pub(crate) fn encode_ws_frame_into(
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

pub(crate) async fn write_ws_frame(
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
pub(crate) enum WsParseError {
    /// Declared payload above the frame budget.
    Oversized,
    /// Framing-rule violation (fragmented or oversized
    /// control frame, RFC 6455 §5.5).
    Malformed,
}

/// Parsed inbound frame header; the payload follows at
/// `header_len` for `payload_len` bytes in the same buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WsFrameHead {
    pub(crate) fin: bool,
    pub(crate) opcode: u8,
    pub(crate) header_len: usize,
    pub(crate) payload_len: usize,
    pub(crate) mask: Option<[u8; 4]>,
}

/// Parse one frame header from `buf`. Ok(None) = need more
/// bytes to decide; Err = the connection must be dropped.
/// The declared length is budget-checked from the header
/// alone, before the payload is buffered or allocated.
/// Control frames (opcode >= 0x8) must be unfragmented and
/// <= 125 bytes (RFC 6455 §5.5).
pub(crate) fn parse_ws_header(
    buf: &[u8],
    expect_masked: bool,
) -> Result<Option<WsFrameHead>, WsParseError> {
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
