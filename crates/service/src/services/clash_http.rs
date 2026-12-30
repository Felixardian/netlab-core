// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- clash_api (experimental/clashapi) ----

pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: HashMap<String, String>,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
    /// Bytes already read past the request head/body (a
    /// websocket client may coalesce its first frame —
    /// ping/close — into the same segment as the upgrade
    /// request). Streaming handlers seed their StreamPeer
    /// with these instead of dropping them.
    pub(crate) leftover: Vec<u8>,
}

/// Query-component decoding (url.ParseQuery): `+` is a space.
pub(crate) fn url_decode(s: &str) -> String {
    decode_component(s, true)
}

/// Path decoding (url.PathUnescape, clashapi/common.go
/// getEscapeParam): `+` stays a literal plus — a tag like
/// `a+b` must not become `a b`. Percent escapes decode once,
/// so `%2F` in a tag becomes `/` and route matching resolves
/// the ambiguity against known tags.
pub(crate) fn path_decode(s: &str) -> String {
    decode_component(s, false)
}

fn decode_component(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whole-request read bound: header + body must arrive
/// within this window and the body is capped, so a
/// slow/half-open client cannot pin a connection task or
/// grow memory without bound (Clash-API task-leak class,
/// reF1nd.1 goroutine-leak fix counterpart).
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REQUEST_BODY: usize = 1024 * 1024;

pub(crate) async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    tokio::time::timeout(REQUEST_READ_TIMEOUT, read_request_inner(stream))
        .await
        .ok()
        .flatten()
}

async fn read_request_inner(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers
                .entry(name.trim().to_ascii_lowercase())
                .or_insert_with(|| value.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BODY {
        return None;
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    let leftover = if body.len() > content_length {
        body[content_length..].to_vec()
    } else {
        Vec::new()
    };
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (
            path_decode(path),
            query.split('&').filter(|pair| !pair.contains(';')).fold(
                HashMap::new(),
                |mut values, pair| {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    values
                        .entry(url_decode(key))
                        .or_insert_with(|| url_decode(value));
                    values
                },
            ),
        ),
        None => (path_decode(&target), HashMap::new()),
    };
    Some(Request {
        method,
        path,
        query,
        headers,
        body,
        leftover,
    })
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        426 => "Upgrade Required",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}

pub(crate) fn websocket_accept_key(key: &str) -> String {
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    crate::service_runtime::base64_encode(&hasher.finalize())
}

pub(crate) fn websocket_frame(payload: &[u8]) -> Vec<u8> {
    websocket_frame_opcode(0x81, payload)
}

fn websocket_frame_opcode(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![opcode];
    match payload.len() {
        len if len < 126 => frame.push(len as u8),
        len if len <= 0xffff => {
            frame.push(126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    frame
}

/// Bounded Clash-API write: a half-open/slow consumer must
/// not pin a connection task forever (streaming endpoints
/// write forever; a wedged write otherwise only ends at
/// engine stop). Returns false on error or timeout; the
/// caller ends the stream/response.
pub(crate) async fn write_bounded<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    bytes: &[u8],
) -> bool {
    let write = async {
        stream.write_all(bytes).await?;
        stream.flush().await
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(10), write).await,
        Ok(Ok(()))
    )
}

/// Inbound side of a streaming endpoint (/traffic, /logs,
/// /connections, /memory). These loops used to only write:
/// a panel that closed its websocket (or a plain-HTTP client
/// that hung up) was noticed only when a later write failed,
/// so quiet streams (logs between lines, connections at a
/// long interval) pinned a connection task and an admission
/// permit long after the peer left, and client pings were
/// never answered. `await_peer` races the loop's next wait
/// (tick sleep, log subscription) against reading the
/// socket: EOF/read error/close frame ends the stream,
/// ping is answered with pong, anything else a panel sends
/// is drained and ignored. Plain HTTP has no frames: reads
/// exist only to observe EOF.
pub(crate) struct StreamPeer {
    websocket: bool,
    /// Unparsed websocket bytes (a frame split across reads,
    /// or seeded leftover from the upgrade request segment).
    buf: Vec<u8>,
    /// Seeded bytes not yet fed through the parser.
    seeded: bool,
    close_reply: Option<Vec<u8>>,
    fragmented: bool,
}

/// Largest inbound websocket frame accepted before the
/// stream is dropped as a protocol error. Panels send only
/// control frames; the cap bounds the parse buffer.
const MAX_PEER_FRAME: usize = 1024 * 1024;

impl StreamPeer {
    /// `leftover` is Request::leftover: bytes coalesced
    /// with the upgrade request, parsed before the first
    /// socket read so an immediate ping/close is not lost.
    pub(crate) fn new(websocket: bool, leftover: &[u8]) -> Self {
        Self {
            websocket,
            buf: if websocket {
                leftover.to_vec()
            } else {
                Vec::new()
            },
            seeded: websocket && !leftover.is_empty(),
            close_reply: None,
            fragmented: false,
        }
    }

    /// Feed inbound bytes; returns (close requested, pong
    /// frames to write). Plain HTTP drains and ignores.
    fn feed(&mut self, data: &[u8]) -> (bool, Vec<Vec<u8>>) {
        if !self.websocket {
            return (false, Vec::new());
        }
        self.buf.extend_from_slice(data);
        let mut pongs = Vec::new();
        loop {
            if self.buf.len() < 2 {
                return (false, pongs);
            }
            let opcode = self.buf[0] & 0x0f;
            let masked = self.buf[1] & 0x80 != 0;
            let len7 = (self.buf[1] & 0x7f) as usize;
            let fin = self.buf[0] & 0x80 != 0;
            let control = opcode & 8 != 0;
            if !masked
                || self.buf[0] & 0x70 != 0
                || !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10)
                || (control && (!fin || len7 > 125))
                || (!control && (opcode == 0) != self.fragmented)
            {
                return (true, pongs);
            }
            let ext = match len7 {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            let header = 2 + ext + if masked { 4 } else { 0 };
            if self.buf.len() < header {
                return (false, pongs);
            }
            let payload_len = match len7 {
                126 => u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize,
                127 => {
                    let mut bytes = [0u8; 8];
                    bytes.copy_from_slice(&self.buf[2..10]);
                    match usize::try_from(u64::from_be_bytes(bytes)) {
                        Ok(len) => len,
                        Err(_) => return (true, pongs),
                    }
                }
                len => len,
            };
            if payload_len > MAX_PEER_FRAME {
                return (true, pongs);
            }
            let total = header + payload_len;
            if self.buf.len() < total {
                return (false, pongs);
            }
            let mut payload = self.buf[header..total].to_vec();
            if masked {
                let mask = &self.buf[2 + ext..header];
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i % 4];
                }
            }
            self.buf.drain(..total);
            if !control {
                self.fragmented = !fin;
            }
            match opcode {
                0x8 => {
                    self.close_reply = Some(close_payload(&payload));
                    return (true, pongs);
                }
                // Ping -> pong with the same payload.
                0x9 => pongs.push(websocket_frame_opcode(0x8a, &payload)),
                // Pong / text / binary / continuation: panels
                // send nothing meaningful on these streams.
                _ => {}
            }
        }
    }
}

/// Await `future` while watching the streaming peer.
/// `None` means the peer is gone (EOF, read error,
/// websocket close, or a failed pong/close write) and the
/// caller ends the stream. The wrapped future must be
/// cancel-safe at its await points (sleeps, interval ticks
/// and broadcast recv all are): it is dropped when the
/// peer goes away and re-created by the caller each loop.
pub(crate) async fn await_peer<T>(
    stream: &mut TcpStream,
    peer: &mut StreamPeer,
    future: impl std::future::Future<Output = T>,
) -> Option<T> {
    let mut future = Box::pin(future);
    let mut chunk = [0u8; 4096];
    loop {
        // Seeded leftover (coalesced with the upgrade
        // request) parses before any socket read.
        let (close, pongs) = if peer.seeded {
            peer.seeded = false;
            peer.feed(&[])
        } else {
            tokio::select! {
                biased;
                value = &mut future => return Some(value),
                read = stream.read(&mut chunk) => {
                    let n = match read {
                        Ok(0) | Err(_) => return None,
                        Ok(n) => n,
                    };
                    peer.feed(&chunk[..n])
                }
            }
        };
        for pong in &pongs {
            if !write_bounded(stream, pong).await {
                return None;
            }
        }
        if close {
            // RFC 6455 close echo; best effort.
            if let Some(payload) = peer.close_reply.take() {
                let _ = write_bounded(stream, &websocket_frame_opcode(0x88, &payload)).await;
            }
            return None;
        }
    }
}

impl Request {
    pub(super) fn websocket(&self) -> bool {
        self.headers
            .get("upgrade")
            .is_some_and(|v| v == "websocket")
    }
    pub(super) fn connection_interval(&self) -> Option<Duration> {
        match self.query.get("interval").map(String::as_str) {
            None | Some("") => Some(Duration::from_secs(1)),
            Some(s) => s
                .parse::<i64>()
                .ok()
                .filter(|v| (1..=i64::MAX / 1_000_000).contains(v))
                .map(|v| Duration::from_millis(v as u64)),
        }
    }
    pub(super) fn origin_allowed(&self, api: &common::ClashApiOptions) -> bool {
        let Some(origin) = self.headers.get("origin").filter(|v| !v.is_empty()) else {
            return true;
        };
        if api.access_control_allow_origin.is_empty()
            || api.access_control_allow_origin.iter().any(|pattern| {
                if pattern == "*" || pattern == origin {
                    return true;
                }
                pattern.split_once('*').is_some_and(|(prefix, suffix)| {
                    origin
                        .strip_prefix(prefix)
                        .is_some_and(|tail| tail.ends_with(suffix))
                })
            })
        {
            return true;
        }
        let Some(host) = self.headers.get("host") else {
            return false;
        };
        origin.parse::<http::Uri>().ok().is_some_and(|uri| {
            uri.scheme().is_some()
                && uri
                    .authority()
                    .is_some_and(|a| a.as_str().eq_ignore_ascii_case(host))
        })
    }
}

// stream.go replies with only the close code. An empty close has no status.
fn close_payload(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() || payload == 1000u16.to_be_bytes() {
        return Vec::new();
    }
    if let [hi, lo, reason @ ..] = payload {
        let code = u16::from_be_bytes([*hi, *lo]);
        if matches!(code,1000..=1003 | 1007..=1011 | 3000..=4999)
            && std::str::from_utf8(reason).is_ok()
        {
            return payload[..2].to_vec();
        }
    }
    1002u16.to_be_bytes().to_vec()
}

// Go Encoder.Encode terminates each message with LF, also inside a text frame.
pub(super) fn json_line(value: &Value) -> Vec<u8> {
    let mut line = escape_json(value.to_string()).into_bytes();
    line.push(b'\n');
    line
}
pub(super) fn escape_json(json: String) -> String {
    if !json.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        return json;
    }
    json.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}
pub(super) fn stream_payload(websocket: bool, line: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(line.len() + 1);
    data.extend_from_slice(line.as_bytes());
    data.push(b'\n');
    if websocket {
        websocket_frame(&data)
    } else {
        data
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;

    /// Client frames are masked (RFC 6455); build one.
    fn masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut frame = vec![0x80 | opcode];
        match payload.len() {
            len if len < 126 => frame.push(0x80 | len as u8),
            len => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
            }
        }
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        frame
    }

    #[test]
    fn ping_split_across_reads_gets_pong() {
        let mut peer = StreamPeer::new(true, &[]);
        let frame = masked_frame(0x9, b"hello");
        let (close, pongs) = peer.feed(&frame[..3]);
        assert!(!close && pongs.is_empty());
        let (close, pongs) = peer.feed(&frame[3..]);
        assert!(!close);
        assert_eq!(pongs, vec![vec![0x8a, 5, b'h', b'e', b'l', b'l', b'o']]);
    }

    #[test]
    fn close_and_oversized_frames_end_stream() {
        let mut peer = StreamPeer::new(true, &[]);
        // Text and pong frames are drained, not fatal.
        let mut data = masked_frame(0x1, b"ignored");
        data.extend(masked_frame(0xa, b""));
        let (close, pongs) = peer.feed(&data);
        assert!(!close && pongs.is_empty());
        let (close, _) = peer.feed(&masked_frame(0x8, &[0x03, 0xe8]));
        assert!(close);

        // A declared payload past the cap is a protocol
        // error, not an unbounded parse buffer.
        let mut peer = StreamPeer::new(true, &[]);
        let mut header = vec![0x81, 0xff];
        header.extend_from_slice(&((MAX_PEER_FRAME as u64 + 1).to_be_bytes()));
        header.extend_from_slice(&[0; 4]);
        let (close, _) = peer.feed(&header);
        assert!(close);
    }

    #[test]
    fn plain_peer_drains_anything() {
        let mut peer = StreamPeer::new(false, &[]);
        let (close, pongs) = peer.feed(&masked_frame(0x8, b""));
        assert!(!close && pongs.is_empty());
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    #[tokio::test]
    async fn await_peer_answers_ping_then_close_ends_wait() {
        let (mut server, mut client) = tcp_pair().await;
        let mut peer = StreamPeer::new(true, &[]);
        client.write_all(&masked_frame(0x9, b"hb")).await.unwrap();
        // The wait itself completes normally; the ping is
        // answered while waiting.
        let value = await_peer(&mut server, &mut peer, async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            42
        })
        .await;
        assert_eq!(value, Some(42));
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [0x8a, 2, b'h', b'b']);

        // A close frame ends a long wait promptly and is
        // echoed.
        client
            .write_all(&masked_frame(0x8, &[0x03, 0xe8]))
            .await
            .unwrap();
        let value = tokio::time::timeout(
            Duration::from_secs(2),
            await_peer(&mut server, &mut peer, std::future::pending::<()>()),
        )
        .await
        .unwrap();
        assert_eq!(value, None);
        let mut got = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [0x88, 0x00]);
    }

    #[tokio::test]
    async fn await_peer_seeded_leftover_ping_gets_pong() {
        // A ping coalesced into the upgrade-request segment
        // arrives as Request::leftover, not a socket read.
        let (mut server, mut client) = tcp_pair().await;
        let mut peer = StreamPeer::new(true, &masked_frame(0x9, b"hb"));
        let value = await_peer(&mut server, &mut peer, async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            7
        })
        .await;
        assert_eq!(value, Some(7));
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [0x8a, 2, b'h', b'b']);
    }

    #[tokio::test]
    async fn await_peer_plain_eof_ends_wait() {
        let (mut server, client) = tcp_pair().await;
        let mut peer = StreamPeer::new(false, &[]);
        drop(client);
        let value = tokio::time::timeout(
            Duration::from_secs(2),
            await_peer(&mut server, &mut peer, std::future::pending::<()>()),
        )
        .await
        .unwrap();
        assert_eq!(value, None);
    }
}

#[cfg(test)]
mod batch108 {
    use super::*;
    #[test]
    fn interval_is_checked_before_handshake() {
        let mut req = Request {
            method: "GET".into(),
            path: "/connections".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body: vec![],
            leftover: vec![],
        };
        for (v, want) in [
            ("", Some(1000)),
            ("1", Some(1)),
            ("30001", Some(30001)),
            ("9223372036854", Some(9223372036854)),
            ("9223372036855", None),
            ("0", None),
            ("-1", None),
            ("bad", None),
        ] {
            req.query.insert("interval".into(), v.into());
            assert_eq!(req.connection_interval().map(|d| d.as_millis()), want);
        }
    }

    #[test]
    fn ws_text_line_and_close_bytes() {
        let text = stream_payload(true, r#"{"up":0,"down":0}"#);
        assert_eq!(&text[2..], b"{\"up\":0,\"down\":0}\n");
        assert_eq!(text[0], 0x81);
        assert_eq!(text[1] as usize, text.len() - 2);
        assert_eq!(
            json_line(&json!({"message":"<&>"})),
            b"{\"message\":\"\\u003c\\u0026\\u003e\"}\n"
        );
        assert_eq!(close_payload(&[3, 233, b'x']), [3, 233]);
        assert_eq!(close_payload(&[3]), [3, 234]);
        assert_eq!(close_payload(&[3, 233, 255]), [3, 234]);
        assert!(close_payload(&[]).is_empty());
    }
}
