//! Split from `xhttp.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

// ---- XHTTP server (transport/v2rayxhttp server.go semantics):
// stream-one, stream-up (GET download + POST upload),
// packet-up (GET download + sequenced POSTs, reordered) over
// HTTP/1.1 or HTTP/2 (TLS ALPN or h2c prior knowledge).
// Sessions are shared across connections via a process-wide
// registry keyed by inbound scope + base path + session id
// (F-X2: two inbounds with the same path must not pair a
// download leg on one with uploads on the other, and a split
// download_settings deployment across two inbounds in one
// process no longer pairs either). Entries are removed when
// the download stream ends, a duplicate download GET for a
// live session is rejected (hub.go 403) instead of
// overwriting it, and idle entries are reaped after
// SESSION_IDLE_TTL so a download leg that dies without
// closing cannot leak the entry forever (hub.go only reaps
// unbound sessions after 30s; ours are always bound, so an
// activity TTL is the deviation that bounds the leak).

/// Per-session upload byte budget: bytes queued between the
/// upload legs (stream-up body / packet-up delivery) and the
/// handler bridge. The old channel bounded only the item
/// count (64), so packet-up posts of up to
/// sc_max_each_post_bytes (default 1_000_000) could queue
/// ~64 MiB per session behind a slow handler. 1 MiB admits
/// one maximum-size post; senders wait for budget (true
/// backpressure into the h2/h3/h1 body pump and, for
/// packet-up, into the POST response), never drop.
pub(crate) const UPLOAD_BYTE_BUDGET: usize = 1024 * 1024;

/// Upload sender with a byte budget (see UPLOAD_BYTE_BUDGET).
/// The permit rides with the queued chunk and is released by
/// the receiver after the chunk is written to the bridge, so
/// queued + in-write bytes never exceed the budget (a single
/// chunk larger than the budget takes the whole budget and
/// is bounded by its own protocol cap).
#[derive(Clone)]
pub(crate) struct UploadTx {
    tx: tokio::sync::mpsc::Sender<(Vec<u8>, tokio::sync::OwnedSemaphorePermit)>,
    budget: std::sync::Arc<tokio::sync::Semaphore>,
}

impl UploadTx {
    pub(crate) async fn send(&self, data: Vec<u8>) -> Result<(), ()> {
        let permits = data.len().clamp(1, UPLOAD_BYTE_BUDGET) as u32;
        let permit = self
            .budget
            .clone()
            .acquire_many_owned(permits)
            .await
            .map_err(|_| ())?;
        self.tx.send((data, permit)).await.map_err(|_| ())
    }
}

pub(crate) type UploadRx =
    tokio::sync::mpsc::Receiver<(Vec<u8>, tokio::sync::OwnedSemaphorePermit)>;

/// Byte-budgeted upload channel; the 64-item cap stays as a
/// secondary bound for many small chunks.
pub(crate) fn upload_channel() -> (UploadTx, UploadRx) {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    (
        UploadTx {
            tx,
            budget: std::sync::Arc::new(tokio::sync::Semaphore::new(UPLOAD_BYTE_BUDGET)),
        },
        rx,
    )
}

/// Drain an upload channel into the handler bridge, holding
/// each chunk's budget permit until the write completes.
pub(crate) fn spawn_upload_drain(
    mut upload_rx: UploadRx,
    mut bridge_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    runtime::spawn_scoped(async move {
        while let Some((data, _permit)) = upload_rx.recv().await {
            if bridge_wr.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = bridge_wr.shutdown().await;
    });
}

pub(crate) struct XHttpSession {
    pub(crate) upload_tx: UploadTx,
    pub(crate) seq: std::sync::Mutex<(u64, std::collections::BTreeMap<u64, Vec<u8>>)>,
    /// sc_max_buffered_posts (config.go default 30).
    pub(crate) max_buffered_posts: usize,
    pub(crate) last_activity: std::sync::Mutex<std::time::Instant>,
}

impl XHttpSession {
    pub(crate) fn touch(&self) {
        *self.last_activity.lock().unwrap() = std::time::Instant::now();
    }
    pub(crate) fn expired(&self) -> bool {
        self.last_activity.lock().unwrap().elapsed() > SESSION_IDLE_TTL
    }
}

/// Idle bound for registry entries (see registry comment).
pub(crate) const SESSION_IDLE_TTL: std::time::Duration = std::time::Duration::from_secs(600);

pub(crate) fn session_key(scope: &str, base: &str, session_id: &str) -> String {
    format!("{scope}\0{base}\0{session_id}")
}

type Sessions = hashlink::LinkedHashMap<String, std::sync::Arc<XHttpSession>>;

pub(crate) fn xhttp_sessions() -> &'static std::sync::Mutex<Sessions> {
    static SESSIONS: std::sync::OnceLock<std::sync::Mutex<Sessions>> = std::sync::OnceLock::new();
    SESSIONS.get_or_init(Default::default)
}

// Activity order puts the earliest deadline at the front. Always check
// the requested key itself, even behind a backlog of expired entries.
// Retire at most one entry per operation and drop its queues after unlock.
fn remove_expired(sessions: &mut Sessions, key: &str) -> Option<std::sync::Arc<XHttpSession>> {
    if sessions.get(key).is_some_and(|s| s.expired()) {
        return sessions.remove(key);
    }
    if sessions.front().is_some_and(|(_, s)| s.expired()) {
        return sessions.pop_front().map(|(_, s)| s);
    }
    None
}

pub(crate) fn remove_session(key: &str) {
    let _removed = xhttp_sessions().lock().unwrap().remove(key);
}

pub(crate) fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn cookie_get(headers: &[(String, String)], name: &str) -> Option<String> {
    let cookie = header_get(headers, "cookie")?;
    for part in cookie.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub(crate) fn query_get(query: &str, name: &str) -> Option<String> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub(crate) async fn read_request_head(
    stream: &mut BoxStream,
    server_max_header_bytes: i64,
    prefix: Vec<u8>,
) -> Result<(String, String, Vec<(String, String)>, Vec<u8>), CoreError> {
    // config.go: 0 = defaultServerMaxHeaderBytes (8192,
    // const.go); Go http.Server MaxHeaderBytes semantics.
    let max_head = if server_max_header_bytes > 0 {
        server_max_header_bytes as usize
    } else {
        8192
    };
    let mut buf = prefix;
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let mut lines = head.lines();
            let first = lines.next().unwrap_or_default();
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or_default().to_string();
            let target = parts.next().unwrap_or_default().to_string();
            let headers = lines
                .filter_map(|line| {
                    line.split_once(':')
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                })
                .collect();
            return Ok((method, target, headers, buf[pos + 4..].to_vec()));
        }
        if buf.len() > max_head {
            return Err(msg("xhttp server: request head too large"));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("xhttp server: empty request"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Pump a request body (chunked or content-length) into a sink
/// closure; returns when the body ends.
pub(crate) async fn pump_body<S, F, Fut>(
    stream: &mut S,
    headers: &[(String, String)],
    leftover: Vec<u8>,
    mut sink: F,
) where
    S: tokio::io::AsyncRead + Unpin,
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = bool>,
{
    let chunked = header_get(headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        let mut pending = leftover;
        let mut chunk = [0u8; 16 * 1024];
        'outer: loop {
            let size = loop {
                if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                    let line = String::from_utf8_lossy(&pending[..pos]).into_owned();
                    pending.drain(..pos + 2);
                    match usize::from_str_radix(
                        line.split(';').next().unwrap_or_default().trim(),
                        16,
                    ) {
                        Ok(size) => break size,
                        Err(_) => break 'outer,
                    }
                }
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            };
            if size == 0 {
                break;
            }
            let mut remaining = size;
            while remaining > 0 {
                if pending.is_empty() {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break 'outer,
                        Ok(n) => pending.extend_from_slice(&chunk[..n]),
                    }
                }
                let take = remaining.min(pending.len());
                let data: Vec<u8> = pending.drain(..take).collect();
                if !sink(data).await {
                    return;
                }
                remaining -= take;
            }
            let mut crlf = 0;
            while crlf < 2 {
                if pending.is_empty() {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break 'outer,
                        Ok(n) => pending.extend_from_slice(&chunk[..n]),
                    }
                }
                pending.drain(..1);
                crlf += 1;
            }
        }
        return;
    }
    let mut remaining = header_get(headers, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut pending = leftover;
    let mut chunk = [0u8; 16 * 1024];
    while remaining > 0 {
        if pending.is_empty() {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => pending.extend_from_slice(&chunk[..n]),
            }
        }
        let take = remaining.min(pending.len());
        let data: Vec<u8> = pending.drain(..take).collect();
        remaining -= take;
        if !sink(data).await {
            return;
        }
    }
}

/// Configured base path, normalized (no query, no trailing
/// slash; empty for root).
pub(crate) fn server_base(options: &XHttpOptions) -> String {
    let base = if options.path.is_empty() {
        "/".to_string()
    } else if options.path.starts_with('/') {
        options.path.clone()
    } else {
        format!("/{}", options.path)
    };
    base.split('?')
        .next()
        .unwrap_or("/")
        .trim_end_matches('/')
        .to_string()
}

/// Extract (session, seq) from one request per the configured
/// placements. None = path outside the base path (404).
pub(crate) fn extract_session_seq(
    options: &XHttpOptions,
    base: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
) -> Option<(Option<String>, Option<u64>)> {
    let suffix = if base.is_empty() {
        path.trim_start_matches('/').to_string()
    } else if path == base || path == format!("{base}/") {
        String::new()
    } else {
        path.strip_prefix(&format!("{base}/"))?.to_string()
    };
    let segments: Vec<String> = suffix
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect();
    let placed = |placement: &str,
                  key: &str,
                  default_key: &str,
                  path_value: Option<&str>|
     -> Option<String> {
        let key = if key.is_empty() { default_key } else { key };
        match placement {
            "" | "path" => path_value.map(|s| s.to_string()),
            "query" => query_get(query, &percent_encode(key)).map(|v| percent_decode(&v)),
            "header" => header_get(headers, key).map(|s| s.to_string()),
            "cookie" => cookie_get(headers, key),
            _ => None,
        }
    };
    // Path segments are consumed only by path-placed fields,
    // in session-then-seq order (splithttp
    // ExtractMetaFromRequest): session in query + seq in
    // path means seq is segments[0], not segments[1] (F-X4).
    let mut segment_index = 0;
    let mut next_segment = |placement: &str| -> Option<&str> {
        if placement.is_empty() || placement == "path" {
            let value = segments.get(segment_index).map(|s| s.as_str());
            segment_index += 1;
            value
        } else {
            None
        }
    };
    let session_segment = next_segment(&options.session_placement);
    let seq_segment = next_segment(&options.seq_placement);
    let session = placed(
        &options.session_placement,
        &options.session_key,
        default_meta_key(&options.session_placement, "X-Session", "x_session"),
        session_segment,
    );
    let seq = placed(
        &options.seq_placement,
        &options.seq_key,
        default_meta_key(&options.seq_placement, "X-Seq", "x_seq"),
        seq_segment,
    )
    .and_then(|v| v.parse::<u64>().ok());
    Some((session, seq))
}

/// Uplink data placement header/cookie payload, if any.
/// Chunked `<key>-N` headers / `<key>_N` cookies reassemble
/// in order (splithttp hub.go); a single unchunked key is
/// also accepted (older clients). Invalid base64 is an
/// error (hub.go 400), never an empty packet.
pub(crate) fn placed_uplink_data(
    options: &XHttpOptions,
    headers: &[(String, String)],
) -> Result<Option<Vec<u8>>, CoreError> {
    let key = uplink_data_key(options);
    let decode = |encoded: String| -> Result<Option<Vec<u8>>, CoreError> {
        if encoded.is_empty() {
            return Ok(None);
        }
        tls::tls::base64_decode_url(&encoded)
            .map(Some)
            .ok_or_else(|| msg("xhttp server: invalid base64 in uplink data"))
    };
    match options.uplink_data_placement.as_str() {
        "header" => {
            let mut encoded = String::new();
            for i in 0.. {
                match header_get(headers, &format!("{key}-{i}")) {
                    Some(chunk) => encoded.push_str(chunk),
                    None => break,
                }
            }
            if encoded.is_empty() {
                if let Some(single) = header_get(headers, &key) {
                    encoded = single.to_string();
                }
            }
            decode(encoded)
        }
        "cookie" => {
            let mut encoded = String::new();
            for i in 0.. {
                match cookie_get(headers, &format!("{key}_{i}")) {
                    Some(chunk) => encoded.push_str(&chunk),
                    None => break,
                }
            }
            if encoded.is_empty() {
                if let Some(single) = cookie_get(headers, &key) {
                    encoded = single;
                }
            }
            decode(encoded)
        }
        _ => Ok(None),
    }
}

/// Server-side packet-up payload cap (hub.go:
/// scMaxEachPostBytes.To, default 1_000_000; over -> 413).
/// Collecting without it buffered an unbounded POST body
/// (and up to sc_max_buffered_posts of them) in memory.
pub(crate) fn max_each_post_bytes(options: &XHttpOptions) -> usize {
    if options.sc_max_each_post_bytes.1 > 0 {
        options.sc_max_each_post_bytes.1 as usize
    } else {
        1_000_000
    }
}

/// Create a session (GET stream-down): register it for upload
/// legs, hand the handler its duplex stream, return the
/// download read half. None = a live session already owns
/// this key (hub.go: duplicate stream-down GET is 403, the
/// existing session is never overwritten).
pub(crate) fn register_session(
    key: &str,
    options: &XHttpOptions,
    handler: &crate::stream::H2StreamHandler,
) -> Option<tokio::io::ReadHalf<tokio::io::DuplexStream>> {
    let retired;
    let (app, bridge_rd, bridge_wr, upload_rx) = {
        let mut sessions = xhttp_sessions().lock().unwrap();
        retired = remove_expired(&mut sessions, key);
        if sessions.contains_key(key) {
            return None;
        }
        // Duplicate check and insertion must share one critical section.
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (bridge_rd, bridge_wr) = tokio::io::split(bridge);
        let (upload_tx, upload_rx) = upload_channel();
        sessions.insert(
            key.to_string(),
            std::sync::Arc::new(XHttpSession {
                upload_tx,
                seq: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
                max_buffered_posts: if options.sc_max_buffered_posts > 0 {
                    options.sc_max_buffered_posts as usize
                } else {
                    30
                },
                last_activity: std::sync::Mutex::new(std::time::Instant::now()),
            }),
        );
        (app, bridge_rd, bridge_wr, upload_rx)
    };
    drop(retired);
    spawn_upload_drain(upload_rx, bridge_wr);
    let handler = handler.clone();
    runtime::spawn_scoped(async move {
        handler(Box::pin(app), None).await;
    });
    Some(bridge_rd)
}

pub(crate) fn lookup_session(key: &str) -> Option<std::sync::Arc<XHttpSession>> {
    let _retired;
    let mut sessions = xhttp_sessions().lock().unwrap();
    _retired = remove_expired(&mut sessions, key);
    let session = sessions.to_back(key)?.clone();
    session.touch();
    Some(session)
}

/// packet-up delivery: buffer by seq, forward the in-order
/// run. Out-of-order buffering beyond sc_max_buffered_posts
/// tears the session down (upload_queue.go Read: "packet
/// queue is too large").
pub(crate) async fn deliver_packet(
    session: &XHttpSession,
    seq: u64,
    body: Vec<u8>,
) -> Result<(), CoreError> {
    let mut deliver = Vec::new();
    {
        let mut state = session.seq.lock().unwrap();
        if seq >= state.0 {
            state.1.insert(seq, body);
        }
        while let Some(data) = {
            let next = state.0;
            state.1.remove(&next)
        } {
            state.0 += 1;
            deliver.push(data);
        }
        if state.1.len() > session.max_buffered_posts {
            return Err(msg("xhttp: packet queue is too large"));
        }
    }
    for data in deliver {
        let _ = session.upload_tx.send(data).await;
    }
    Ok(())
}

/// Server request validation (splithttp hub.go ServeHTTP,
/// F-X6): host allow-list (404), CORS preflight (200),
/// padding presence/length (400), mode gating (400).
/// Returns Some(status) when the request must be answered
/// with that status instead of dispatched. hub.go does not
/// validate uplink_http_method (any non-GET, or GET with a
/// seq, is uplink), so neither do we.
pub(crate) fn validate_server_request(
    options: &XHttpOptions,
    method: &str,
    query: &str,
    headers: &[(String, String)],
    session: &Option<String>,
    seq: &Option<u64>,
) -> Option<u16> {
    if !options.host.is_empty() {
        let request_host = header_get(headers, "host").unwrap_or_default();
        let valid = options.host.iter().any(|config| {
            let request = request_host.to_ascii_lowercase();
            let config = config.to_ascii_lowercase();
            // internet.IsValidHTTPHost: strip request port.
            let request = match request.rsplit_once(':') {
                Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h.to_string(),
                _ => request,
            };
            request == config
        });
        if !valid {
            return Some(404);
        }
    }
    if method.eq_ignore_ascii_case("OPTIONS")
        && header_get(headers, "access-control-request-method").is_some()
    {
        return Some(200);
    }
    // Padding (xpadding.go ExtractXPaddingFromRequest +
    // IsPaddingValid).
    let padding = extract_padding(options, query, headers);
    let (from, to) = if options.x_padding_bytes.1 > 0 {
        options.x_padding_bytes
    } else {
        (100, 1000)
    };
    let valid = match padding {
        Some(value) if !value.is_empty() => {
            if options.x_padding_obfs_mode && options.x_padding_method == "tokenish" {
                let bits: usize = value.bytes().map(huffman_bits).sum();
                let huff_len = bits.div_ceil(8) as i64;
                huff_len >= (from - 32).max(0) && huff_len <= to + 32
            } else {
                let len = value.len() as i64;
                len >= from && len <= to
            }
        }
        _ => false,
    };
    if !valid {
        return Some(400);
    }
    let mode = options.mode.as_str();
    if session.is_none() && !matches!(mode, "" | "auto" | "stream-one" | "stream-up") {
        return Some(400);
    }
    let is_uplink = !method.eq_ignore_ascii_case("GET") || seq.is_some();
    if is_uplink && session.is_some() {
        if seq.is_none() && !matches!(mode, "" | "auto" | "stream-up") {
            return Some(400);
        }
        if seq.is_some() && !matches!(mode, "" | "auto" | "packet-up") {
            return Some(400);
        }
    }
    None
}

pub(crate) fn extract_padding(
    options: &XHttpOptions,
    query: &str,
    headers: &[(String, String)],
) -> Option<String> {
    if !options.x_padding_obfs_mode {
        if let Some(referer) = header_get(headers, "referer") {
            let (_, referer_query) = referer.split_once('?')?;
            return query_get(referer_query, "x_padding");
        }
        return query_get(query, "x_padding");
    }
    let key = if options.x_padding_key.is_empty() {
        "x_padding"
    } else {
        options.x_padding_key.as_str()
    };
    let header = if options.x_padding_header.is_empty() {
        "X-Padding"
    } else {
        options.x_padding_header.as_str()
    };
    if let Some(cookie) = cookie_get(headers, key) {
        if !cookie.is_empty() {
            return Some(cookie);
        }
    }
    if let Some(value) = header_get(headers, header) {
        if value.is_empty() {
            return query_get(query, key).filter(|v| !v.is_empty());
        }
        if options.x_padding_placement == "header" {
            return Some(value.to_string());
        }
        if let Some((_, header_query)) = value.split_once('?') {
            return query_get(header_query, key);
        }
        return None;
    }
    query_get(query, key).filter(|v| !v.is_empty())
}

/// Stream-up response padding (server.go handleStreamUp):
/// periodic X writes of x_padding_bytes length every
/// sc_stream_up_server_secs (default 20-80), only for clients
/// carrying the Referer compat marker or obfs padding.
/// Returns the (interval range, padding length) to use.
pub(crate) fn stream_up_padding(
    options: &XHttpOptions,
    headers: &[(String, String)],
) -> Option<((i64, i64), usize)> {
    let marker = header_get(headers, "referer").is_some() || options.x_padding_obfs_mode;
    let range = if options.sc_stream_up_server_secs.1 == 0 {
        (20, 80)
    } else {
        options.sc_stream_up_server_secs
    };
    if !marker || range.1 <= 0 {
        return None;
    }
    let padding_len = rand_range(options.x_padding_bytes, (100, 1000)).max(0) as usize;
    Some((range, padding_len))
}

pub(crate) fn stream_up_interval(range: (i64, i64)) -> std::time::Duration {
    std::time::Duration::from_secs(rand_range(range, (20, 80)).max(1) as u64)
}

/// XHTTP server entry (server.go): dispatch on the negotiated
/// ALPN — "h2" serves HTTP/2 streams, "http/1.1" serves
/// HTTP/1.1 requests, and no ALPN (plaintext, or a TLS stack
/// that does not surface the negotiation, e.g. REALITY) sniffs
/// the h2c client preface (server.go ServeHTTP PRI handling),
/// falling back to HTTP/1.1. Any other negotiated protocol is
/// an explicit error.
pub async fn xhttp_serve(
    mut stream: BoxStream,
    options: &XHttpOptions,
    handler: crate::stream::H2StreamHandler,
    negotiated_alpn: Option<&str>,
    scope: &str,
) -> Result<(), CoreError> {
    // server.go NewServer: download_settings is client-only.
    if options.download_settings.is_some() {
        return Err(msg("xhttp: download_settings is a client-only option"));
    }
    // fd passthrough: handler streams report the underlay
    // TCP fd (multiplex brutal Upstream() walk).
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let handler: crate::stream::H2StreamHandler = std::sync::Arc::new(move |stream, source| {
        let handler = handler.clone();
        Box::pin(async move {
            handler(common::preserve_raw_fd(stream, underlay_fd), source).await;
        })
    });
    match negotiated_alpn {
        Some("h2") => xhttp_serve_h2(stream, options, handler, scope).await,
        Some("http/1.1") => xhttp_serve_h1(stream, options, handler, Vec::new(), scope).await,
        Some(other) => Err(msg(format!(
            "xhttp server: unexpected negotiated ALPN {other:?}; expected h2 or http/1.1"
        ))),
        None => {
            // Sniff the HTTP/2 client connection preface
            // ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", RFC 9113
            // §3.4) byte by byte against what arrives; the
            // first mismatch means HTTP/1.1 with the sniffed
            // bytes as the request-head prefix.
            const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            let mut prefix: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            while prefix.len() < PREFACE.len() {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                prefix.extend_from_slice(&chunk[..n]);
                if !PREFACE.starts_with(&prefix[..prefix.len().min(PREFACE.len())]) {
                    break;
                }
            }
            if prefix.len() >= PREFACE.len() && prefix[..PREFACE.len()] == *PREFACE {
                // Replay the preface (+ any frames that rode
                // along) into the h2 handshake.
                let (app, bridge) = tokio::io::duplex(64 * 1024);
                let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge);
                let (mut rd, mut wr) = tokio::io::split(stream);
                runtime::spawn_scoped(async move {
                    if bridge_wr.write_all(&prefix).await.is_ok() {
                        let _ = tokio::io::copy(&mut rd, &mut bridge_wr).await;
                    }
                    let _ = bridge_wr.shutdown().await;
                });
                runtime::spawn_scoped(async move {
                    let _ = tokio::io::copy(&mut bridge_rd, &mut wr).await;
                    let _ = wr.shutdown().await;
                });
                xhttp_serve_h2(Box::pin(app), options, handler, scope).await
            } else {
                xhttp_serve_h1(stream, options, handler, prefix, scope).await
            }
        }
    }
}

pub(crate) async fn xhttp_serve_h1(
    mut stream: BoxStream,
    options: &XHttpOptions,
    handler: crate::stream::H2StreamHandler,
    mut prefix: Vec<u8>,
    scope: &str,
) -> Result<(), CoreError> {
    let base = server_base(options);
    let download_head = |options: &XHttpOptions| -> String {
        let mut head = "HTTP/1.1 200 OK\r\n".to_string();
        if !options.no_sse_header {
            head.push_str("Content-Type: text/event-stream\r\n");
        }
        head.push_str("Cache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n");
        head
    };
    // packet-up POSTs reuse the connection (xmux keep-alive
    // pool), so loop; the long-lived request kinds (GET
    // download, stream-one, stream-up) end the connection.
    loop {
        let (method, target, headers, leftover) = match read_request_head(
            &mut stream,
            options.server_max_header_bytes,
            std::mem::take(&mut prefix),
        )
        .await
        {
            Ok(head) => head,
            // Clean close between keep-alive requests.
            Err(_) if prefix.is_empty() => return Ok(()),
            Err(e) => return Err(e),
        };
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (target.clone(), String::new()),
        };
        let Some((session, seq)) = extract_session_seq(options, &base, &path, &query, &headers)
        else {
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        if let Some(status) =
            validate_server_request(options, &method, &query, &headers, &session, &seq)
        {
            let reason = match status {
                200 => "OK",
                404 => "Not Found",
                _ => "Bad Request",
            };
            let _ = stream
                .write_all(
                    format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                )
                .await;
            if status == 200 {
                continue;
            }
            return Ok(());
        }

        if method.eq_ignore_ascii_case("GET") && seq.is_none() {
            // Download stream: create session + handler stream.
            let Some(session_id) = session else {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            };
            let key = session_key(scope, &base, &session_id);
            let Some(mut bridge_rd) = register_session(&key, options, &handler) else {
                let _ = stream
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            };
            stream.write_all(download_head(options).as_bytes()).await?;
            let mut buf = [0u8; 16 * 1024];
            loop {
                match bridge_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_chunk(&mut stream, &buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            remove_session(&key);
            return Ok(());
        }

        // Upload (POST or configured uplink method).
        let Some(session_id) = session else {
            // stream-one: chunked up + chunked down on one request.
            let (app, bridge) = tokio::io::duplex(64 * 1024);
            let (mut bridge_rd, bridge_wr) = tokio::io::split(bridge);
            let handler = handler.clone();
            runtime::spawn_scoped(async move {
                handler(Box::pin(app), None).await;
            });
            stream.write_all(download_head(options).as_bytes()).await?;
            let (mut rd, mut wr) = tokio::io::split(stream);
            let (upload_tx, upload_rx) = upload_channel();
            spawn_upload_drain(upload_rx, bridge_wr);
            let upload = async {
                pump_body(&mut rd, &headers, leftover, move |data| {
                    let upload_tx = upload_tx.clone();
                    async move { upload_tx.send(data).await.is_ok() }
                })
                .await;
            };
            let download = async {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match bridge_rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if write_chunk(&mut wr, &buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = wr.write_all(b"0\r\n\r\n").await;
                let _ = wr.shutdown().await;
            };
            tokio::join!(upload, download);
            return Ok(());
        };

        let key = session_key(scope, &base, &session_id);
        let Some(session_state) = lookup_session(&key) else {
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        let placed_data = match placed_uplink_data(options, &headers) {
            Ok(data) => data,
            Err(_) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        if let Some(seq) = seq {
            // packet-up: collect body, deliver in seq order,
            // then serve the next POST on this connection.
            let limit = max_each_post_bytes(options);
            let mut body = placed_data.unwrap_or_default();
            let mut overflow = body.len() > limit;
            if body.is_empty() {
                let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
                let sink_collected = collected.clone();
                let overflow_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let sink_overflow = overflow_flag.clone();
                pump_body(&mut stream, &headers, leftover, move |data| {
                    let collected = sink_collected.clone();
                    let overflow_flag = sink_overflow.clone();
                    async move {
                        let mut collected = collected.lock().unwrap();
                        if collected.len() + data.len() > limit {
                            overflow_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                            return false;
                        }
                        collected.extend_from_slice(&data);
                        true
                    }
                })
                .await;
                overflow = overflow_flag.load(std::sync::atomic::Ordering::Relaxed);
                body = collected.lock().unwrap().clone();
            }
            if overflow {
                let _ = stream
                    .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
            if deliver_packet(&session_state, seq, body).await.is_err() {
                remove_session(&key);
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
            continue;
        }
        // stream-up: chunked upload body into the session;
        // response carries periodic X padding when enabled
        // (handleStreamUp), else an empty 200.
        if let Some(data) = placed_data {
            let _ = session_state.upload_tx.send(data).await;
        }
        let upload_tx = session_state.upload_tx.clone();
        match stream_up_padding(options, &headers) {
            Some((range, padding_len)) => {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nX-Accel-Buffering: no\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await;
                let (mut rd, wr) = tokio::io::split(stream);
                let wr = std::sync::Arc::new(tokio::sync::Mutex::new(wr));
                let padding_wr = wr.clone();
                let padding_task = runtime::spawn_scoped(async move {
                    loop {
                        let chunk = vec![b'X'; padding_len];
                        if write_chunk(&mut *padding_wr.lock().await, &chunk)
                            .await
                            .is_err()
                        {
                            return;
                        }
                        tokio::time::sleep(stream_up_interval(range)).await;
                    }
                });
                pump_body(&mut rd, &headers, leftover, move |data| {
                    let upload_tx = upload_tx.clone();
                    async move { upload_tx.send(data).await.is_ok() }
                })
                .await;
                padding_task.abort();
                let _ = wr.lock().await.write_all(b"0\r\n\r\n").await;
            }
            None => {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
                pump_body(&mut stream, &headers, leftover, move |data| {
                    let upload_tx = upload_tx.clone();
                    async move { upload_tx.send(data).await.is_ok() }
                })
                .await;
            }
        }
        return Ok(());
    }
}

/// h2 server: every request stream on the connection is one
/// xhttp request (GET download / stream-one / stream-up /
/// packet-up POST), mirroring server.go over http2.Server.
pub(crate) async fn xhttp_serve_h2(
    stream: BoxStream,
    options: &XHttpOptions,
    handler: crate::stream::H2StreamHandler,
    scope: &str,
) -> Result<(), CoreError> {
    // Shared inbound h2 builder: receive windows stream
    // 4 MiB / connection 16 MiB and the 250 concurrent-stream
    // cap (Go x/net/http2 server default), instead of the h2
    // crate's bare defaults (64 KiB window, unlimited
    // streams — one connection could spawn unbounded handler
    // tasks). The connection window bounds total in-flight
    // upload buffering per connection; capacity is released
    // only after the sink consumes (pump_body_h2), so the
    // larger stream window is not a buffering promise beyond
    // the connection cap.
    let mut builder = crate::h2_server_builder();
    if options.server_max_header_bytes > 0 {
        // Explicit cap only: the 8192 default is Go
        // http.Server MaxHeaderBytes (HTTP/1.1); Go's h2
        // server uses its own much larger header-list limit.
        builder.max_header_list_size(options.server_max_header_bytes as u32);
    }
    let mut connection = builder
        .handshake(stream)
        .await
        .map_err(|e| msg(format!("xhttp server h2 handshake: {e}")))?;
    while let Some(accepted) = connection.accept().await {
        let (request, respond) =
            accepted.map_err(|e| msg(format!("xhttp server h2 accept: {e}")))?;
        let options = options.clone();
        let handler = handler.clone();
        let scope = scope.to_string();
        runtime::spawn_scoped(async move {
            xhttp_handle_h2_request(request, respond, &options, &handler, &scope).await;
        });
    }
    Ok(())
}

pub(crate) fn h2_respond_status(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    status: http::StatusCode,
) {
    let response = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())
        .unwrap();
    let _ = respond.send_response(response, true);
}

pub(crate) fn h2_respond_download(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    options: &XHttpOptions,
) -> Option<h2::SendStream<bytes::Bytes>> {
    let mut builder = http::Response::builder().status(http::StatusCode::OK);
    if !options.no_sse_header {
        builder = builder.header(http::header::CONTENT_TYPE, "text/event-stream");
    }
    let response = builder
        .header(http::header::CACHE_CONTROL, "no-cache")
        .body(())
        .unwrap();
    respond.send_response(response, false).ok()
}

/// Pump an h2 request body into a sink closure. Capacity is
/// released only after the sink consumes the chunk (the sink
/// waits on the session byte budget), so a slow handler
/// throttles the uploading peer through the flow-control
/// window instead of letting the h2 crate buffer DATA
/// without bound behind an already-replenished window.
pub(crate) async fn pump_body_h2<F, Fut>(mut recv_stream: h2::RecvStream, mut sink: F)
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = bool>,
{
    while let Some(Ok(data)) = recv_stream.data().await {
        let len = data.len();
        if !sink(data.to_vec()).await {
            return;
        }
        let _ = recv_stream.flow_control().release_capacity(len);
    }
}

pub(crate) async fn xhttp_handle_h2_request(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    options: &XHttpOptions,
    handler: &crate::stream::H2StreamHandler,
    scope: &str,
) {
    let method = request.method().to_string();
    let target = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    if let Some(authority) = request.uri().authority() {
        headers.push(("host".to_string(), authority.to_string()));
    }
    let body = request.into_body();
    let base = server_base(options);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let Some((session, seq)) = extract_session_seq(options, &base, &path, &query, &headers) else {
        h2_respond_status(&mut respond, http::StatusCode::NOT_FOUND);
        return;
    };
    if let Some(status) =
        validate_server_request(options, &method, &query, &headers, &session, &seq)
    {
        h2_respond_status(
            &mut respond,
            http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::BAD_REQUEST),
        );
        return;
    }

    if method.eq_ignore_ascii_case("GET") && seq.is_none() {
        // Download stream: create session + handler stream.
        let Some(session_id) = session else {
            h2_respond_status(&mut respond, http::StatusCode::BAD_REQUEST);
            return;
        };
        let key = session_key(scope, &base, &session_id);
        let Some(mut bridge_rd) = register_session(&key, options, handler) else {
            h2_respond_status(&mut respond, http::StatusCode::FORBIDDEN);
            return;
        };
        let Some(mut send_stream) = h2_respond_download(&mut respond, options) else {
            remove_session(&key);
            return;
        };
        let mut buf = [0u8; 16 * 1024];
        loop {
            match bridge_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    // Capacity-waiting send: bare send_data
                    // queues beyond the peer window without
                    // bound behind a slow download consumer.
                    if !crate::h2_send_data(
                        &mut send_stream,
                        bytes::Bytes::copy_from_slice(&buf[..n]),
                    )
                    .await
                    {
                        break;
                    }
                }
            }
        }
        let _ = send_stream.send_data(bytes::Bytes::new(), true);
        remove_session(&key);
        return;
    }

    // Upload (POST or configured uplink method).
    let Some(session_id) = session else {
        // stream-one: DATA frames up + DATA frames down on one
        // h2 stream.
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut bridge_rd, bridge_wr) = tokio::io::split(bridge);
        let handler = handler.clone();
        runtime::spawn_scoped(async move {
            handler(Box::pin(app), None).await;
        });
        let Some(mut send_stream) = h2_respond_download(&mut respond, options) else {
            return;
        };
        let (upload_tx, upload_rx) = upload_channel();
        spawn_upload_drain(upload_rx, bridge_wr);
        let upload = async {
            pump_body_h2(body, move |data| {
                let upload_tx = upload_tx.clone();
                async move { upload_tx.send(data).await.is_ok() }
            })
            .await;
        };
        let download = async {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match bridge_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if !crate::h2_send_data(
                            &mut send_stream,
                            bytes::Bytes::copy_from_slice(&buf[..n]),
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send_stream.send_data(bytes::Bytes::new(), true);
        };
        tokio::join!(upload, download);
        return;
    };

    let key = session_key(scope, &base, &session_id);
    let Some(session_state) = lookup_session(&key) else {
        h2_respond_status(&mut respond, http::StatusCode::NOT_FOUND);
        return;
    };
    let placed_data = match placed_uplink_data(options, &headers) {
        Ok(data) => data,
        Err(_) => {
            h2_respond_status(&mut respond, http::StatusCode::BAD_REQUEST);
            return;
        }
    };
    if let Some(seq) = seq {
        // packet-up: collect the DATA body, deliver in seq
        // order, answer 200 on the same stream.
        let limit = max_each_post_bytes(options);
        let mut packet = placed_data.unwrap_or_default();
        let mut overflow = packet.len() > limit;
        if packet.is_empty() {
            let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink_collected = collected.clone();
            let overflow_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let sink_overflow = overflow_flag.clone();
            pump_body_h2(body, move |data| {
                let collected = sink_collected.clone();
                let overflow_flag = sink_overflow.clone();
                async move {
                    let mut collected = collected.lock().unwrap();
                    if collected.len() + data.len() > limit {
                        overflow_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                        return false;
                    }
                    collected.extend_from_slice(&data);
                    true
                }
            })
            .await;
            overflow = overflow_flag.load(std::sync::atomic::Ordering::Relaxed);
            packet = collected.lock().unwrap().clone();
        }
        if overflow {
            h2_respond_status(&mut respond, http::StatusCode::PAYLOAD_TOO_LARGE);
            return;
        }
        if deliver_packet(&session_state, seq, packet).await.is_err() {
            remove_session(&key);
            h2_respond_status(&mut respond, http::StatusCode::INTERNAL_SERVER_ERROR);
            return;
        }
        h2_respond_status(&mut respond, http::StatusCode::OK);
        return;
    }
    // stream-up: DATA body into the session; 200 head first
    // (handleStreamUp writes the header before the upload
    // drains).
    let response = http::Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .unwrap();
    let send_stream = match respond.send_response(response, false) {
        Ok(send_stream) => send_stream,
        Err(_) => return,
    };
    if let Some(data) = placed_data {
        let _ = session_state.upload_tx.send(data).await;
    }
    // tokio Mutex: the padding send waits for flow-control
    // capacity like every other h2 send (a window-closed peer
    // must not accumulate queued padding); aborting the task
    // after the upload ends releases the lock for the final
    // empty DATA frame.
    let send_stream = std::sync::Arc::new(tokio::sync::Mutex::new(send_stream));
    let padding_task = stream_up_padding(options, &headers).map(|(range, padding_len)| {
        let send_stream = send_stream.clone();
        runtime::spawn_scoped(async move {
            loop {
                let chunk = bytes::Bytes::from(vec![b'X'; padding_len]);
                if !crate::h2_send_data(&mut *send_stream.lock().await, chunk).await {
                    return;
                }
                tokio::time::sleep(stream_up_interval(range)).await;
            }
        })
    });
    let upload_tx = session_state.upload_tx.clone();
    pump_body_h2(body, move |data| {
        let upload_tx = upload_tx.clone();
        async move { upload_tx.send(data).await.is_ok() }
    })
    .await;
    if let Some(task) = padding_task {
        task.abort();
    }
    let _ = send_stream
        .lock()
        .await
        .send_data(bytes::Bytes::new(), true);
}

/// HTTP/3 server (h3.go serveH3): one QUIC connection, every
/// request stream is one xhttp request, mirroring server.go
/// over http3.Server. The engine binds the UDP endpoint when
/// inbound TLS ALPN is exactly ["h3"] (server.go isH3).
pub async fn xhttp_serve_h3(
    conn: quinn::Connection,
    options: &XHttpOptions,
    handler: crate::stream::H2StreamHandler,
    scope: &str,
) -> Result<(), CoreError> {
    if options.download_settings.is_some() {
        return Err(msg("xhttp: download_settings is a client-only option"));
    }
    let mut connection =
        h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
            .await
            .map_err(|e| msg(format!("xhttp server h3 handshake: {e}")))?;
    loop {
        match connection.accept().await {
            Ok(Some(resolver)) => {
                let options = options.clone();
                let handler = handler.clone();
                let scope = scope.to_string();
                runtime::spawn_scoped(async move {
                    xhttp_handle_h3_request(resolver, &options, &handler, &scope).await;
                });
            }
            Ok(None) => return Ok(()),
            Err(_) => return Ok(()),
        }
    }
}

pub(crate) type H3ServerSend =
    h3::server::RequestStream<h3_quinn::SendStream<bytes::Bytes>, bytes::Bytes>;
pub(crate) type H3ServerRecv = h3::server::RequestStream<h3_quinn::RecvStream, bytes::Bytes>;

pub(crate) async fn h3_respond_status(send: &mut H3ServerSend, status: http::StatusCode) {
    let response = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())
        .unwrap();
    let _ = send.send_response(response).await;
    let _ = send.finish().await;
}

pub(crate) async fn h3_respond_download(send: &mut H3ServerSend, options: &XHttpOptions) -> bool {
    let mut builder = http::Response::builder().status(http::StatusCode::OK);
    if !options.no_sse_header {
        builder = builder.header(http::header::CONTENT_TYPE, "text/event-stream");
    }
    let response = builder
        .header(http::header::CACHE_CONTROL, "no-cache")
        .body(())
        .unwrap();
    send.send_response(response).await.is_ok()
}

/// Pump an h3 request body into a sink closure.
pub(crate) async fn pump_body_h3<F, Fut>(mut recv: H3ServerRecv, mut sink: F)
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = bool>,
{
    use bytes::Buf;
    while let Ok(Some(mut data)) = recv.recv_data().await {
        let chunk = data.copy_to_bytes(data.remaining()).to_vec();
        if !sink(chunk).await {
            return;
        }
    }
}

pub(crate) async fn xhttp_handle_h3_request(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, bytes::Bytes>,
    options: &XHttpOptions,
    handler: &crate::stream::H2StreamHandler,
    scope: &str,
) {
    let Ok((request, stream)) = resolver.resolve_request().await else {
        return;
    };
    let method = request.method().to_string();
    let target = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    if let Some(authority) = request.uri().authority() {
        headers.push(("host".to_string(), authority.to_string()));
    }
    let (mut send, recv) = stream.split();
    let base = server_base(options);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let Some((session, seq)) = extract_session_seq(options, &base, &path, &query, &headers) else {
        h3_respond_status(&mut send, http::StatusCode::NOT_FOUND).await;
        return;
    };
    if let Some(status) =
        validate_server_request(options, &method, &query, &headers, &session, &seq)
    {
        h3_respond_status(
            &mut send,
            http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::BAD_REQUEST),
        )
        .await;
        return;
    }

    if method.eq_ignore_ascii_case("GET") && seq.is_none() {
        // Download stream: create session + handler stream.
        let Some(session_id) = session else {
            h3_respond_status(&mut send, http::StatusCode::BAD_REQUEST).await;
            return;
        };
        let key = session_key(scope, &base, &session_id);
        let Some(mut bridge_rd) = register_session(&key, options, handler) else {
            h3_respond_status(&mut send, http::StatusCode::FORBIDDEN).await;
            return;
        };
        if !h3_respond_download(&mut send, options).await {
            remove_session(&key);
            return;
        }
        let mut buf = [0u8; 16 * 1024];
        loop {
            match bridge_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send
                        .send_data(bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = send.finish().await;
        remove_session(&key);
        return;
    }

    // Upload (POST or configured uplink method).
    let Some(session_id) = session else {
        // stream-one: DATA frames up + down on one h3 stream.
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut bridge_rd, bridge_wr) = tokio::io::split(bridge);
        let handler = handler.clone();
        runtime::spawn_scoped(async move {
            handler(Box::pin(app), None).await;
        });
        if !h3_respond_download(&mut send, options).await {
            return;
        }
        let (upload_tx, upload_rx) = upload_channel();
        spawn_upload_drain(upload_rx, bridge_wr);
        let upload = async {
            pump_body_h3(recv, move |data| {
                let upload_tx = upload_tx.clone();
                async move { upload_tx.send(data).await.is_ok() }
            })
            .await;
        };
        let download = async {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match bridge_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if send
                            .send_data(bytes::Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send.finish().await;
        };
        tokio::join!(upload, download);
        return;
    };

    let key = session_key(scope, &base, &session_id);
    let Some(session_state) = lookup_session(&key) else {
        h3_respond_status(&mut send, http::StatusCode::NOT_FOUND).await;
        return;
    };
    let placed_data = match placed_uplink_data(options, &headers) {
        Ok(data) => data,
        Err(_) => {
            h3_respond_status(&mut send, http::StatusCode::BAD_REQUEST).await;
            return;
        }
    };
    if let Some(seq) = seq {
        // packet-up: collect the DATA body, deliver in seq
        // order, answer 200 on the same stream.
        let limit = max_each_post_bytes(options);
        let mut packet = placed_data.unwrap_or_default();
        let mut overflow = packet.len() > limit;
        if packet.is_empty() {
            let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink_collected = collected.clone();
            let overflow_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let sink_overflow = overflow_flag.clone();
            pump_body_h3(recv, move |data| {
                let collected = sink_collected.clone();
                let overflow_flag = sink_overflow.clone();
                async move {
                    let mut collected = collected.lock().unwrap();
                    if collected.len() + data.len() > limit {
                        overflow_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                        return false;
                    }
                    collected.extend_from_slice(&data);
                    true
                }
            })
            .await;
            overflow = overflow_flag.load(std::sync::atomic::Ordering::Relaxed);
            packet = collected.lock().unwrap().clone();
        }
        if overflow {
            h3_respond_status(&mut send, http::StatusCode::PAYLOAD_TOO_LARGE).await;
            return;
        }
        if deliver_packet(&session_state, seq, packet).await.is_err() {
            remove_session(&key);
            h3_respond_status(&mut send, http::StatusCode::INTERNAL_SERVER_ERROR).await;
            return;
        }
        h3_respond_status(&mut send, http::StatusCode::OK).await;
        return;
    }
    // stream-up: DATA body into the session; 200 head first.
    let response = http::Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .unwrap();
    if send.send_response(response).await.is_err() {
        return;
    }
    if let Some(data) = placed_data {
        let _ = session_state.upload_tx.send(data).await;
    }
    let send = std::sync::Arc::new(tokio::sync::Mutex::new(send));
    let padding_task = stream_up_padding(options, &headers).map(|(range, padding_len)| {
        let send = send.clone();
        runtime::spawn_scoped(async move {
            loop {
                let chunk = bytes::Bytes::from(vec![b'X'; padding_len]);
                if send.lock().await.send_data(chunk).await.is_err() {
                    return;
                }
                tokio::time::sleep(stream_up_interval(range)).await;
            }
        })
    });
    let upload_tx = session_state.upload_tx.clone();
    pump_body_h3(recv, move |data| {
        let upload_tx = upload_tx.clone();
        async move { upload_tx.send(data).await.is_ok() }
    })
    .await;
    if let Some(task) = padding_task {
        task.abort();
    }
    let _ = send.lock().await.finish().await;
}

#[cfg(test)]
mod backpressure_tests {
    use super::*;

    fn session(max_buffered_posts: usize) -> (std::sync::Arc<XHttpSession>, UploadRx) {
        let (upload_tx, rx) = upload_channel();
        (
            std::sync::Arc::new(XHttpSession {
                upload_tx,
                seq: Default::default(),
                max_buffered_posts,
                last_activity: std::sync::Mutex::new(std::time::Instant::now()),
            }),
            rx,
        )
    }

    #[test]
    fn expiry_budget_and_direct_key_check() {
        let mut table = Sessions::new();
        for key in ["oldest", "next", "requested", "live"] {
            let (s, _) = session(1);
            if key != "live" {
                *s.last_activity.lock().unwrap() -=
                    SESSION_IDLE_TTL + std::time::Duration::from_secs(1);
            }
            table.insert(key.to_owned(), s);
        }
        assert!(remove_expired(&mut table, "requested").is_some());
        assert!(!table.contains_key("requested"));
        assert_eq!(table.len(), 3);
        assert!(remove_expired(&mut table, "live").is_some());
        assert!(!table.contains_key("oldest"));
        assert_eq!(table.len(), 2);
        assert!(remove_expired(&mut table, "absent").is_some());
        assert!(remove_expired(&mut table, "live").is_none());
        assert!(table.contains_key("live"));
    }

    #[tokio::test]
    async fn packet_reordering_and_pending_limit() {
        let (s, mut rx) = session(2);
        deliver_packet(&s, 2, vec![2]).await.unwrap();
        deliver_packet(&s, 1, vec![1]).await.unwrap();
        assert!(rx.try_recv().is_err());
        deliver_packet(&s, 0, vec![0]).await.unwrap();
        for i in 0..3 {
            assert_eq!(rx.try_recv().unwrap().0, vec![i]);
        }
        deliver_packet(&s, 4, vec![]).await.unwrap();
        deliver_packet(&s, 5, vec![]).await.unwrap();
        assert!(deliver_packet(&s, 6, vec![]).await.is_err());
    }

    /// Byte budget: two 600 KiB chunks cannot both queue
    /// behind a stalled bridge (budget 1 MiB); the second
    /// sender waits until the first chunk is consumed, then
    /// proceeds — bounded queueing, no drop. The old
    /// 64-item channel admitted both (and 62 more).
    #[tokio::test]
    async fn upload_byte_budget_waits_and_recovers() {
        let (tx, mut rx) = upload_channel();
        tx.send(vec![1u8; 600 * 1024]).await.expect("first fits");
        let tx2 = tx.clone();
        let second = tokio::spawn(async move { tx2.send(vec![2u8; 600 * 1024]).await });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!second.is_finished(), "second chunk must wait for budget");
        let (data, permit) = rx.recv().await.expect("first chunk");
        assert_eq!(data.len(), 600 * 1024);
        drop(permit);
        tokio::time::timeout(std::time::Duration::from_secs(5), second)
            .await
            .expect("second recovers")
            .expect("task")
            .expect("send");
        let (data, _permit) = rx.recv().await.expect("second chunk");
        assert_eq!(data.len(), 600 * 1024);
        assert!(data.iter().all(|b| *b == 2));
    }

    /// Concurrent-stream cap: the h2 server advertises
    /// max_concurrent_streams=250 (shared inbound builder).
    /// 250 held stream-one requests get response heads; the
    /// 251st is held by flow control until one stream ends,
    /// then it is admitted. With the old bare builder
    /// (unlimited) all 251 answered immediately.
    #[tokio::test]
    async fn h2_server_concurrent_stream_cap() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let options = XHttpOptions::default();
        let handler: crate::stream::H2StreamHandler = std::sync::Arc::new(|stream, _| {
            Box::pin(async move {
                let mut stream = stream;
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf).await;
            })
        });
        tokio::spawn(async move {
            let _ = xhttp_serve_h2(Box::pin(server_io), &options, handler, "test-cap").await;
        });
        let (mut send_request, connection) = crate::h2_client_builder()
            .handshake(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let padding = "X".repeat(100);
        let mut send_streams = Vec::new();
        let mut responses = Vec::new();
        for _ in 0..251 {
            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri(format!("https://example.com/?x_padding={padding}"))
                .body(())
                .unwrap();
            // No ready(): send_request queues beyond the
            // advertised limit inside the h2 client, which is
            // exactly the admission control under test.
            let (response, send_stream) = send_request
                .send_request(request, false)
                .expect("send_request");
            responses.push(response);
            send_streams.push(send_stream);
        }
        // First 250 answer; the 251st waits.
        for response in responses.iter_mut().take(250) {
            let response = tokio::time::timeout(std::time::Duration::from_secs(10), response)
                .await
                .expect("within cap answers")
                .expect("response");
            assert!(response.status().is_success());
        }
        let mut last = responses.into_iter().nth(250).expect("251st");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(400), &mut last)
                .await
                .is_err(),
            "251st stream must wait for a slot"
        );
        // End one stream: handler sees EOF, server ends the
        // download side, the slot frees, 251st is admitted.
        let _ = send_streams[0].send_data(bytes::Bytes::new(), true);
        let response = tokio::time::timeout(std::time::Duration::from_secs(10), last)
            .await
            .expect("251st admitted after slot frees")
            .expect("response");
        assert!(response.status().is_success());
    }
}
