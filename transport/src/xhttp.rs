//! XHTTP (splithttp) client + HTTP/1.1 server transport, SBR extension
//! (Felixardian/sing-box branch SBR: `option/v2rayxhttp.go`,
//! `transport/v2rayxhttp/`; semantics from XTLS/Xray-core
//! splithttp). Official sing-box has no xhttp transport.
//!
//! Modes: stream-one (single POST, chunked up + chunked down),
//! stream-up (GET download + POST upload long request),
//! packet-up (GET download + sequenced POST packets), auto
//! (packet-up, or stream-one with REALITY — the engine passes
//! reality through mode resolution; here auto = packet-up when a
//! redial closure is available, else stream-one).
//! Session/seq placement: path (default), query, header, cookie.
//! Uplink data placement: body (default), header, cookie
//! (base64url). Padding: Referer header with x_padding query of
//! repeated 'X' (100-1000 default, x_padding_bytes range);
//! x_padding_obfs_mode placements cookie/header/query/
//! queryInHeader with custom key/header and repeat-x/tokenish
//! methods (transport/v2rayxhttp/xpadding.go), session_id_table/
//! length custom session IDs (config.go generateSessionID).
//! Download: Content-Type text/event-stream unless no_sse_header,
//! upload application/grpc unless no_grpc_header.
//!
//! xmux (transport/v2rayxhttp/mux.go): packet-up POSTs run over
//! a pool of reusable HTTP/1.1 connections bounded by
//! max_connections (default 3) or max_concurrency, rotating by
//! h_max_request_times / h_max_reusable_secs, idle-closed after
//! h_keep_alive_period. download_settings
//! (xhttp.go newDownloadEndpoint): the GET stream-down leg dials
//! its own server/tls/dialer with its own nested XHTTP
//! parameters; upload stays on the outer config.
//! quic_congestion/quic_up are parsed and validated
//! (config.go); they only take effect on the h3 path.
//!
//! Deviations (explicit): HTTP/1.1 only (official SBR uses h2
//! by default and h3 when ALPN is exactly ["h3"]; here h3 ALPN
//! errors explicitly instead of silently speaking HTTP/1.1, so
//! quic_congestion/quic_up have no data-plane effect yet);
//! the xmux pool is scoped to one logical connection (official
//! pools per outbound endpoint across logical connections) and
//! HTTP/1.1 carries one POST per connection, so
//! max_concurrency bounds parallel POSTs rather than streams
//! per connection; c_max_reuse_times is therefore satisfied by
//! construction; sc_max_buffered_posts/
//! sc_stream_up_server_secs/server_max_header_bytes are
//! server-side knobs accepted here; user_agent browser header
//! sets are reduced to a User-Agent header only.

use common::{msg, BoxStream, CoreError};
use option::XHttpOptions;
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn rand_range(range: (i64, i64), default: (i64, i64)) -> i64 {
    let (from, to) = if range == (0, 0) { default } else { range };
    if to <= from {
        return from;
    }
    from + (crate::tls13::rand_bytes(2)[0] as i64 * 256 + crate::tls13::rand_bytes(1)[0] as i64)
        % (to - from + 1)
}

fn session_id(options: &XHttpOptions) -> String {
    if !options.session_id_table.is_empty() {
        let table = match options.session_id_table.as_str() {
            "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "HEX" => "0123456789ABCDEF",
            "alphabet" => "abcdefghijklmnopqrstuvwxyz",
            "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
            "hex" => "0123456789abcdef",
            "number" => "0123456789",
            other => other,
        };
        let length = rand_range(options.session_id_length, (0, 0)).max(0) as usize;
        if length > 0 && !table.is_empty() {
            let bytes = crate::tls13::rand_bytes(length);
            return bytes
                .iter()
                .map(|b| table.as_bytes()[*b as usize % table.len()] as char)
                .collect();
        }
    }
    let b = crate::tls13::rand_bytes(16);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6] & 0x0f, b[7], (b[8] & 0x3f) | 0x80, b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

struct Placement {
    path_suffix: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
}

fn place(
    placement: &str,
    key: &str,
    default_key: &str,
    value: &str,
    out: &mut Placement,
) -> Result<(), CoreError> {
    let key = if key.is_empty() { default_key } else { key };
    match placement {
        "" | "path" => {
            out.path_suffix.push('/');
            out.path_suffix.push_str(value);
        }
        "query" => out.query.push((key.to_string(), value.to_string())),
        "header" => out.headers.push((key.to_string(), value.to_string())),
        "cookie" => out.cookies.push((key.to_string(), value.to_string())),
        other => {
            return Err(msg(format!(
                "xhttp transport: unsupported placement: {other}"
            )))
        }
    }
    Ok(())
}

fn huffman_bits(byte: u8) -> usize {
    // RFC 7541 Appendix B code lengths for base62 + X/Z adjust.
    match byte {
        b'0'..=b'2' | b'A' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
        b'3'..=b'9'
        | b'b'
        | b'd'
        | b'f'
        | b'g'
        | b'h'
        | b'l'
        | b'm'
        | b'n'
        | b'p'
        | b'r'
        | b'u' => 6,
        b'X' | b'Z' => 8,
        _ => 7,
    }
}

fn padding_value(options: &XHttpOptions, length: usize) -> String {
    if length == 0 {
        return String::new();
    }
    if options.x_padding_obfs_mode && options.x_padding_method == "tokenish" {
        // xpadding.go generateTokenishPaddingBase62: base62 string
        // whose HPACK Huffman length matches the target +-2.
        const CHARSET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let n = ((length as f64) / 0.8).ceil().max(1.0) as usize;
        let mut value: Vec<u8> = crate::tls13::rand_bytes(n)
            .iter()
            .map(|b| CHARSET[*b as usize % CHARSET.len()])
            .collect();
        let mut adjust = b'X';
        for _ in 0..150 {
            let bits: usize = value.iter().map(|b| huffman_bits(*b)).sum();
            let huff_len = bits.div_ceil(8);
            let diff = huff_len as i64 - length as i64;
            if diff.abs() <= 2 {
                break;
            }
            if diff < 0 {
                value.push(adjust);
                adjust = if adjust == b'X' { b'Z' } else { b'X' };
            } else if value.len() > 1 {
                value.pop();
            } else {
                break;
            }
        }
        return String::from_utf8_lossy(&value).into_owned();
    }
    "X".repeat(length)
}

#[allow(clippy::too_many_arguments)]
fn build_request(
    options: &XHttpOptions,
    method: &str,
    host: &str,
    session: Option<&str>,
    seq: Option<u64>,
    content_type: Option<&str>,
    chunked: bool,
    content_length: Option<usize>,
    extra_headers: &[(String, String)],
) -> Result<String, CoreError> {
    let mut placement = Placement {
        path_suffix: String::new(),
        query: Vec::new(),
        headers: Vec::new(),
        cookies: Vec::new(),
    };
    if let Some(session) = session {
        place(
            &options.session_placement,
            &options.session_key,
            "x_session",
            session,
            &mut placement,
        )?;
    }
    if let Some(seq) = seq {
        place(
            &options.seq_placement,
            &options.seq_key,
            "x_seq",
            &seq.to_string(),
            &mut placement,
        )?;
    }
    let base_path = if options.path.is_empty() {
        "/".to_string()
    } else if options.path.starts_with('/') {
        options.path.clone()
    } else {
        format!("/{}", options.path)
    };
    let (path_only, existing_query) = match base_path.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (base_path, None),
    };
    let mut path = format!(
        "{}{}",
        path_only.trim_end_matches('/'),
        placement.path_suffix
    );
    if path.is_empty() {
        path = "/".to_string();
    }
    let mut query: Vec<String> = Vec::new();
    if let Some(q) = existing_query {
        query.push(q);
    }
    for (k, v) in &placement.query {
        query.push(format!("{k}={v}"));
    }
    // Padding (xpadding.go): default Referer queryInHeader;
    // obfs mode placements cookie/header/query/queryInHeader.
    let padding_len = rand_range(options.x_padding_bytes, (100, 1000)).max(0) as usize;
    let padding = padding_value(options, padding_len);
    let mut padding_headers: Vec<(String, String)> = Vec::new();
    let mut padding_cookies: Vec<(String, String)> = Vec::new();
    if options.x_padding_obfs_mode {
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
        match options.x_padding_placement.as_str() {
            "" | "queryInHeader" => padding_headers.push((
                header.to_string(),
                format!("https://{host}{path_only}?{key}={padding}"),
            )),
            "header" => padding_headers.push((header.to_string(), padding)),
            "cookie" => padding_cookies.push((key.to_string(), padding)),
            "query" => query.push(format!("{key}={padding}")),
            other => {
                return Err(msg(format!(
                    "xhttp: unsupported padding placement: {other}"
                )))
            }
        }
    } else {
        padding_headers.push((
            "Referer".to_string(),
            format!("https://{host}{path_only}?x_padding={padding}"),
        ));
    }
    if !query.is_empty() {
        path = format!("{path}?{}", query.join("&"));
    }
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in &padding_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(content_type) = content_type {
        req.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if chunked {
        req.push_str("Transfer-Encoding: chunked\r\n");
    }
    if let Some(len) = content_length {
        req.push_str(&format!("Content-Length: {len}\r\n"));
    }
    if !options.user_agent.is_empty() {
        let ua = match options.user_agent.as_str() {
            "chrome" => "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "firefox" => "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
            "safari" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
            "edge" => "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
            "curl" => "curl/8.11.0",
            "golang" => "Go-http-client/2.0",
            other => other,
        };
        req.push_str(&format!("User-Agent: {ua}\r\n"));
    }
    for (k, v) in options
        .headers
        .iter()
        .chain(placement.headers.iter())
        .chain(extra_headers.iter())
    {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    placement.cookies.extend(padding_cookies);
    if !placement.cookies.is_empty() {
        let cookie = placement
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        req.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    req.push_str("\r\n");
    Ok(req)
}

fn pick_host(options: &XHttpOptions, fallback: &str) -> String {
    if options.host.is_empty() {
        fallback.to_string()
    } else {
        options.host[(crate::tls13::rand_bytes(1)[0] as usize) % options.host.len()].clone()
    }
}

async fn read_response_head<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), CoreError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("xhttp transport: empty response"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let mut lines = head.lines();
            let status_line = lines.next().unwrap_or_default();
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let headers = lines
                .filter_map(|line| {
                    line.split_once(':')
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                })
                .collect();
            return Ok((status, headers, buf[pos + 4..].to_vec()));
        }
        if buf.len() > 64 * 1024 {
            return Err(msg("xhttp transport: response head too large"));
        }
    }
}

/// Decode a chunked (or raw) response body into app writes.
async fn pump_download<S: tokio::io::AsyncRead + Unpin>(
    mut stream: S,
    headers: &[(String, String)],
    leftover: Vec<u8>,
    mut app_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if !chunked {
        if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = tokio::io::copy(&mut stream, &mut app_wr).await;
        let _ = app_wr.shutdown().await;
        return;
    }
    let mut pending = leftover;
    let mut chunk = [0u8; 16 * 1024];
    'outer: loop {
        // Parse chunk size line.
        let size = loop {
            if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&pending[..pos]).into_owned();
                pending.drain(..pos + 2);
                let size_str = line.split(';').next().unwrap_or_default().trim();
                match usize::from_str_radix(size_str, 16) {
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
            if app_wr.write_all(&data).await.is_err() {
                return;
            }
            remaining -= take;
        }
        // Trailing CRLF after chunk data.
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
    let _ = app_wr.shutdown().await;
}

async fn write_chunk<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    data: &[u8],
) -> std::io::Result<()> {
    stream
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await
}

fn upload_content_type(options: &XHttpOptions) -> Option<&'static str> {
    if options.no_grpc_header {
        None
    } else {
        Some("application/grpc")
    }
}

fn download_accept(options: &XHttpOptions) -> Vec<(String, String)> {
    if options.no_sse_header {
        Vec::new()
    } else {
        vec![("Accept".to_string(), "text/event-stream".to_string())]
    }
}

/// stream-one over an existing stream (also auto fallback).
pub async fn xhttp_wrap(
    mut stream: BoxStream,
    options: &XHttpOptions,
    fallback_host: &str,
) -> Result<BoxStream, CoreError> {
    let mode = if options.mode.is_empty() {
        "auto"
    } else {
        options.mode.as_str()
    };
    if mode != "stream-one" && mode != "auto" {
        return Err(msg(format!(
            "xhttp transport: mode {mode} needs multiple connections (engine redial path)"
        )));
    }
    let host = pick_host(options, fallback_host);
    let method = if options.uplink_http_method.is_empty() {
        "POST"
    } else {
        options.uplink_http_method.as_str()
    };
    let req = build_request(
        options,
        method,
        &host,
        None,
        None,
        upload_content_type(options),
        true,
        None,
        &download_accept(options),
    )?;
    stream.write_all(req.as_bytes()).await?;
    // Response head arrives after server accepts; read it in the
    // download pump so upload can proceed concurrently. But the
    // caller expects dial completion; Xray stream-one also returns
    // before response. We still surface immediate rejection by
    // peeking with a short timeout is racy, so just bridge.
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, app_wr) = tokio::io::split(bridge);
    let (mut rd, mut wr) = tokio::io::split(stream);
    tokio::spawn(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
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
    });
    tokio::spawn(async move {
        match read_response_head(&mut rd).await {
            Ok((status, headers, leftover)) if (200..300).contains(&status) => {
                pump_download(rd, &headers, leftover, app_wr).await;
            }
            _ => {
                let mut app_wr = app_wr;
                let _ = app_wr.shutdown().await;
            }
        }
    });
    Ok(Box::pin(app))
}

/// Resolved xmux limits (transport/v2rayxhttp/config.go +
/// mux.go): an absent or all-zero xmux gets the Xray defaults
/// max_connections=3, h_max_request_times=600-900,
/// h_max_reusable_secs=1800-3000.
struct XmuxLimits {
    /// Parallel packet-up POSTs / pooled connections.
    parallel: usize,
    h_max_request_times: (i64, i64),
    h_max_reusable_secs: (i64, i64),
    /// Idle pooled-connection lifetime; None = keep-alive off.
    idle_timeout: Option<std::time::Duration>,
}

fn xmux_limits(options: &XHttpOptions) -> XmuxLimits {
    let xmux = options.xmux.clone().unwrap_or_default();
    let all_zero = xmux.max_concurrency == (0, 0)
        && xmux.max_connections == (0, 0)
        && xmux.c_max_reuse_times == (0, 0)
        && xmux.h_max_request_times == (0, 0)
        && xmux.h_max_reusable_secs == (0, 0)
        && xmux.h_keep_alive_period == 0;
    let (max_connections, h_max_request_times, h_max_reusable_secs) = if all_zero {
        ((3, 3), (600, 900), (1800, 3000))
    } else {
        (
            xmux.max_connections,
            xmux.h_max_request_times,
            xmux.h_max_reusable_secs,
        )
    };
    // mux.go getXmuxClient: max_connections caps the pool;
    // max_concurrency caps streams per connection (HTTP/1.1
    // here: parallel POSTs, pool grows to match). Unbounded
    // (both zero in a partial xmux) falls back to the default
    // pool size so POSTs stay bounded.
    let parallel = if max_connections.1 > 0 {
        rand_range(max_connections, (0, 0))
    } else if xmux.max_concurrency.1 > 0 {
        rand_range(xmux.max_concurrency, (0, 0))
    } else {
        3
    }
    .clamp(1, 64) as usize;
    let idle_timeout = match xmux.h_keep_alive_period {
        // 0 = default (H2 45s in mux.go terms; applied here as
        // the HTTP/1.1 idle timeout), negative = off.
        0 => Some(std::time::Duration::from_secs(45)),
        secs if secs > 0 => Some(std::time::Duration::from_secs(secs as u64)),
        _ => None,
    };
    XmuxLimits {
        parallel,
        h_max_request_times,
        h_max_reusable_secs,
        idle_timeout,
    }
}

/// One pooled HTTP/1.1 connection for packet-up POSTs
/// (mux.go xmuxClient: leftRequests + unreusableAt).
struct PooledConn {
    stream: BoxStream,
    left_requests: i64,
    unreusable_at: Option<std::time::Instant>,
    last_used: std::time::Instant,
}

impl PooledConn {
    fn reusable(&self, idle_timeout: Option<std::time::Duration>) -> bool {
        if self.left_requests <= 0 {
            return false;
        }
        if self
            .unreusable_at
            .is_some_and(|at| std::time::Instant::now() > at)
        {
            return false;
        }
        if let Some(timeout) = idle_timeout {
            if self.last_used.elapsed() > timeout {
                return false;
            }
        }
        true
    }
}

/// stream-up / packet-up / auto with redial closures producing a
/// fresh tls-wrapped stream per HTTP request. `download_dial`
/// is the download_settings endpoint (its own server/tls/
/// dialer, built by the engine); when present the GET
/// stream-down leg uses it with the nested download XHTTP
/// parameters, exactly like xhttp.go DialContext.
#[allow(clippy::too_many_arguments)]
pub async fn xhttp_dial<F, Fut, G, Gut>(
    options: &XHttpOptions,
    fallback_host: &str,
    reality: bool,
    mut dial: F,
    download_dial: Option<G>,
) -> Result<BoxStream, CoreError>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<BoxStream, CoreError>>,
    G: FnMut() -> Gut + Send + 'static,
    Gut: Future<Output = Result<BoxStream, CoreError>>,
{
    let download = options
        .download_settings
        .as_ref()
        .filter(|d| d.enabled != Some(false));
    if download.is_some() && download_dial.is_none() {
        return Err(msg(
            "xhttp: download_settings requires the engine download dial path",
        ));
    }
    let mode = if options.mode.is_empty() {
        "auto"
    } else {
        options.mode.as_str()
    };
    // xhttp.go DialContext mode resolution.
    let mode = if mode == "auto" {
        if reality {
            if download.is_some() {
                "stream-up"
            } else {
                "stream-one"
            }
        } else {
            "packet-up"
        }
    } else {
        mode
    };
    if mode == "stream-one" {
        if download.is_some() {
            return Err(msg(
                "xhttp: can not use download_settings in stream-one mode",
            ));
        }
        let stream = dial().await?;
        return xhttp_wrap(stream, options, fallback_host).await;
    }
    let host = pick_host(options, fallback_host);
    let session = session_id(options);
    let options = options.clone();

    // Download: GET <path>/<session>, on the download endpoint
    // with its nested parameters when download_settings is set
    // (session id still comes from the upload config).
    let (download_options, download_host) = match &download {
        Some(download) => {
            let fallback = if download.server.is_empty() {
                fallback_host
            } else {
                download.server.as_str()
            };
            (
                download.options.clone(),
                pick_host(&download.options, fallback),
            )
        }
        None => (options.clone(), host.clone()),
    };
    let mut download_stream = match download_dial {
        Some(mut download_dial) => download_dial().await?,
        None => dial().await?,
    };
    let req = build_request(
        &download_options,
        "GET",
        &download_host,
        Some(&session),
        None,
        None,
        false,
        None,
        &download_accept(&download_options),
    )?;
    download_stream.write_all(req.as_bytes()).await?;
    let (status, headers, leftover) = read_response_head(&mut download_stream).await?;
    if !(200..300).contains(&status) {
        return Err(msg(format!(
            "xhttp transport: download unexpected status {status}"
        )));
    }

    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, app_wr) = tokio::io::split(bridge);
    let chunked_headers = headers.clone();
    tokio::spawn(async move {
        pump_download(download_stream, &chunked_headers, leftover, app_wr).await;
    });

    let method = if options.uplink_http_method.is_empty() {
        "POST".to_string()
    } else {
        options.uplink_http_method.clone()
    };
    if mode == "stream-up" {
        let mut upload = dial().await?;
        let req = build_request(
            &options,
            &method,
            &host,
            Some(&session),
            None,
            upload_content_type(&options),
            true,
            None,
            &[],
        )?;
        upload.write_all(req.as_bytes()).await?;
        tokio::spawn(async move {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_chunk(&mut upload, &buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = upload.write_all(b"0\r\n\r\n").await;
            let _ = upload.shutdown().await;
        });
    } else {
        // packet-up: sequenced POSTs over the xmux pool
        // (mux.go): up to `parallel` POSTs in flight on
        // reusable connections, rotating by request count and
        // age. The dial future is not necessarily Send (engine
        // dial recursion), so run the upload loop on its own
        // current-thread runtime with a LocalSet.
        let max_post =
            rand_range(options.sc_max_each_post_bytes, (1_000_000, 1_000_000)).max(1024) as usize;
        let chunk_size = rand_range(options.uplink_chunk_size, (0, 0));
        let min_interval_ms = rand_range(options.sc_min_posts_interval_ms, (30, 30)).max(0) as u64;
        let data_placement = options.uplink_data_placement.clone();
        let data_key = if options.uplink_data_key.is_empty() {
            // config.go defaultMetaKey for uplink data.
            match data_placement.as_str() {
                "cookie" => "x_data".to_string(),
                _ => "X-Data".to_string(),
            }
        } else {
            options.uplink_data_key.clone()
        };
        let limits = xmux_limits(&options);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("xhttp packet-up runtime");
            let local = tokio::task::LocalSet::new();
            local.block_on(&runtime, async move {
                let dial = std::rc::Rc::new(std::cell::RefCell::new(dial));
                let pool: std::rc::Rc<std::cell::RefCell<Vec<PooledConn>>> =
                    std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(limits.parallel));
                let failed = std::rc::Rc::new(std::cell::Cell::new(false));
                let mut seq: u64 = 0;
                let mut buf = vec![0u8; max_post.min(64 * 1024)];
                let mut last_post: Option<std::time::Instant> = None;
                'read: loop {
                    let n = match app_rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let mut offset = 0;
                    while offset < n {
                        if failed.get() {
                            break 'read;
                        }
                        let take = if chunk_size > 0 {
                            (chunk_size as usize).min(n - offset)
                        } else {
                            n - offset
                        };
                        let payload = buf[offset..offset + take].to_vec();
                        offset += take;
                        // sc_min_posts_interval_ms pacing between
                        // POST starts (xhttp.go runPacketUp).
                        if min_interval_ms > 0 {
                            if let Some(last) = last_post {
                                let wait = std::time::Duration::from_millis(min_interval_ms)
                                    .saturating_sub(last.elapsed());
                                if !wait.is_zero() {
                                    tokio::time::sleep(wait).await;
                                }
                            }
                        }
                        last_post = Some(std::time::Instant::now());
                        let Ok(permit) = semaphore.clone().acquire_owned().await else {
                            break 'read;
                        };
                        let this_seq = seq;
                        seq += 1;
                        let dial = dial.clone();
                        let pool = pool.clone();
                        let failed = failed.clone();
                        let options = options.clone();
                        let host = host.clone();
                        let session = session.clone();
                        let method = method.clone();
                        let data_placement = data_placement.clone();
                        let data_key = data_key.clone();
                        let h_max_request_times = limits.h_max_request_times;
                        let h_max_reusable_secs = limits.h_max_reusable_secs;
                        let idle_timeout = limits.idle_timeout;
                        tokio::task::spawn_local(async move {
                            let _permit = permit;
                            // Checkout a reusable pooled
                            // connection (mux.go getXmuxClient
                            // pruning), else dial fresh.
                            let pooled = {
                                let mut pool = pool.borrow_mut();
                                pool.retain(|conn| conn.reusable(idle_timeout));
                                pool.pop()
                            };
                            let mut conn = match pooled {
                                Some(conn) => conn,
                                None => {
                                    let dial_future = {
                                        let mut dial = dial.borrow_mut();
                                        dial()
                                    };
                                    let stream = dial_future.await;
                                    let Ok(stream) = stream else {
                                        failed.set(true);
                                        return;
                                    };
                                    let left_requests = rand_range(h_max_request_times, (0, 0));
                                    let reusable_secs = rand_range(h_max_reusable_secs, (0, 0));
                                    PooledConn {
                                        stream,
                                        left_requests: if left_requests > 0 {
                                            left_requests
                                        } else {
                                            i64::MAX
                                        },
                                        unreusable_at: (reusable_secs > 0).then(|| {
                                            std::time::Instant::now()
                                                + std::time::Duration::from_secs(
                                                    reusable_secs as u64,
                                                )
                                        }),
                                        last_used: std::time::Instant::now(),
                                    }
                                }
                            };
                            let (extra, body): (Vec<(String, String)>, Vec<u8>) =
                                match data_placement.as_str() {
                                    "" | "body" | "auto" => (Vec::new(), payload),
                                    "header" => (
                                        vec![(
                                            data_key.clone(),
                                            crate::stream::base64_url_encode(&payload),
                                        )],
                                        Vec::new(),
                                    ),
                                    "cookie" => (
                                        vec![(
                                            "Cookie".to_string(),
                                            format!(
                                                "{data_key}={}",
                                                crate::stream::base64_url_encode(&payload)
                                            ),
                                        )],
                                        Vec::new(),
                                    ),
                                    _ => {
                                        failed.set(true);
                                        return;
                                    }
                                };
                            let Ok(req) = build_request(
                                &options,
                                &method,
                                &host,
                                Some(&session),
                                Some(this_seq),
                                upload_content_type(&options),
                                false,
                                Some(body.len()),
                                &extra,
                            ) else {
                                failed.set(true);
                                return;
                            };
                            conn.left_requests -= 1;
                            if conn.stream.write_all(req.as_bytes()).await.is_err()
                                || conn.stream.write_all(&body).await.is_err()
                            {
                                failed.set(true);
                                return;
                            }
                            // Drain the POST response; keep the
                            // connection for reuse unless the
                            // server asked to close it.
                            match read_response_head(&mut conn.stream).await {
                                Ok((status, headers, leftover)) => {
                                    if !(200..300).contains(&status) {
                                        failed.set(true);
                                        return;
                                    }
                                    let close = headers.iter().any(|(k, v)| {
                                        k == "connection"
                                            && v.to_ascii_lowercase().contains("close")
                                    });
                                    // Drain a content-length body
                                    // before reuse.
                                    let mut remaining = headers
                                        .iter()
                                        .find(|(k, _)| k == "content-length")
                                        .and_then(|(_, v)| v.parse::<usize>().ok())
                                        .unwrap_or(0)
                                        .saturating_sub(leftover.len());
                                    let mut drain = [0u8; 4096];
                                    while remaining > 0 {
                                        match conn.stream.read(&mut drain).await {
                                            Ok(0) | Err(_) => {
                                                remaining = usize::MAX;
                                                break;
                                            }
                                            Ok(n) => {
                                                remaining = remaining.saturating_sub(n);
                                            }
                                        }
                                    }
                                    if !close && remaining == 0 && conn.reusable(idle_timeout) {
                                        conn.last_used = std::time::Instant::now();
                                        pool.borrow_mut().push(conn);
                                    }
                                }
                                Err(_) => {
                                    failed.set(true);
                                }
                            }
                        });
                    }
                }
                // Let in-flight POSTs finish before dropping the
                // pool (their data is already sequenced).
                let _ = semaphore.acquire_many(limits.parallel as u32).await;
            });
        });
    }
    Ok(Box::pin(app))
}

// ---- XHTTP server (transport/v2rayxhttp server.go semantics,
// HTTP/1.1): stream-one (single POST chunked both ways),
// stream-up (GET download + POST upload), packet-up (GET
// download + sequenced POSTs, reordered). Sessions are shared
// across connections via a process-wide registry keyed by
// base path + session id (the per-connection dispatch has no
// inbound-scoped state slot); entries are removed when the
// download stream ends. h2/h3 server modes are not ported.

struct XHttpSession {
    upload_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    seq: std::sync::Mutex<(u64, std::collections::BTreeMap<u64, Vec<u8>>)>,
}

fn xhttp_sessions(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<XHttpSession>>> {
    static SESSIONS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<XHttpSession>>>,
    > = std::sync::OnceLock::new();
    SESSIONS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn cookie_get(headers: &[(String, String)], name: &str) -> Option<String> {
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

fn query_get(query: &str, name: &str) -> Option<String> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

async fn read_request_head(
    stream: &mut BoxStream,
    server_max_header_bytes: i64,
) -> Result<(String, String, Vec<(String, String)>, Vec<u8>), CoreError> {
    // config.go: 0 = defaultServerMaxHeaderBytes (8192,
    // const.go); Go http.Server MaxHeaderBytes semantics.
    let max_head = if server_max_header_bytes > 0 {
        server_max_header_bytes as usize
    } else {
        8192
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("xhttp server: empty request"));
        }
        buf.extend_from_slice(&chunk[..n]);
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
    }
}

/// Pump a request body (chunked or content-length) into a sink
/// closure; returns when the body ends.
async fn pump_body<S, F, Fut>(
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

pub async fn xhttp_serve(
    mut stream: BoxStream,
    options: &XHttpOptions,
    handler: crate::stream::H2StreamHandler,
) -> Result<(), CoreError> {
    // server.go NewServer: download_settings is client-only.
    if options.download_settings.is_some() {
        return Err(msg("xhttp: download_settings is a client-only option"));
    }
    let (method, target, headers, leftover) =
        read_request_head(&mut stream, options.server_max_header_bytes).await?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let base = if options.path.is_empty() {
        "/".to_string()
    } else if options.path.starts_with('/') {
        options.path.clone()
    } else {
        format!("/{}", options.path)
    };
    let base = base
        .split('?')
        .next()
        .unwrap_or("/")
        .trim_end_matches('/')
        .to_string();
    let suffix = if base.is_empty() {
        path.trim_start_matches('/').to_string()
    } else if path == base || path == format!("{base}/") {
        String::new()
    } else if let Some(rest) = path.strip_prefix(&format!("{base}/")) {
        rest.to_string()
    } else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };
    let segments: Vec<&str> = suffix.split('/').filter(|s| !s.is_empty()).collect();
    let placed = |placement: &str,
                  key: &str,
                  default_key: &str,
                  path_value: Option<&str>|
     -> Option<String> {
        let key = if key.is_empty() { default_key } else { key };
        match placement {
            "" | "path" => path_value.map(|s| s.to_string()),
            "query" => query_get(&query, key),
            "header" => header_get(&headers, key).map(|s| s.to_string()),
            "cookie" => cookie_get(&headers, key),
            _ => None,
        }
    };
    let session = placed(
        &options.session_placement,
        &options.session_key,
        "x_session",
        segments.first().copied(),
    );
    let seq = placed(
        &options.seq_placement,
        &options.seq_key,
        "x_seq",
        segments.get(1).copied(),
    )
    .and_then(|v| v.parse::<u64>().ok());

    let download_head = |options: &XHttpOptions| -> String {
        let mut head = "HTTP/1.1 200 OK\r\n".to_string();
        if !options.no_sse_header {
            head.push_str("Content-Type: text/event-stream\r\n");
        }
        head.push_str("Cache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n");
        head
    };

    if method.eq_ignore_ascii_case("GET") {
        // Download stream: create session + handler stream.
        let Some(session_id) = session else {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        let key = format!("{base}\0{session_id}");
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge);
        let (upload_tx, mut upload_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        tokio::spawn(async move {
            while let Some(data) = upload_rx.recv().await {
                if bridge_wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = bridge_wr.shutdown().await;
        });
        {
            let mut sessions = xhttp_sessions().lock().unwrap();
            sessions.insert(
                key.clone(),
                std::sync::Arc::new(XHttpSession {
                    upload_tx,
                    seq: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
                }),
            );
        }
        tokio::spawn(async move {
            handler(Box::pin(app)).await;
        });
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
        xhttp_sessions().lock().unwrap().remove(&key);
        return Ok(());
    }

    // Upload (POST or configured uplink method).
    let Some(session_id) = session else {
        // stream-one: chunked up + chunked down on one request.
        let (app, bridge) = tokio::io::duplex(64 * 1024);
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge);
        tokio::spawn(async move {
            handler(Box::pin(app)).await;
        });
        stream.write_all(download_head(options).as_bytes()).await?;
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (upload_tx, mut upload_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        tokio::spawn(async move {
            while let Some(data) = upload_rx.recv().await {
                if bridge_wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = bridge_wr.shutdown().await;
        });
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

    let key = format!("{base}\0{session_id}");
    let Some(session_state) = xhttp_sessions().lock().unwrap().get(&key).cloned() else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };
    // Uplink data placement header/cookie carries the payload.
    let data_key = if options.uplink_data_key.is_empty() {
        "x_data"
    } else {
        options.uplink_data_key.as_str()
    };
    let placed_data = match options.uplink_data_placement.as_str() {
        "header" => header_get(&headers, data_key).and_then(crate::tls::base64_decode_url),
        "cookie" => cookie_get(&headers, data_key).and_then(|v| crate::tls::base64_decode_url(&v)),
        _ => None,
    };
    if let Some(seq) = seq {
        // packet-up: collect body, deliver in seq order.
        let mut body = placed_data.unwrap_or_default();
        if body.is_empty() {
            let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink_collected = collected.clone();
            pump_body(&mut stream, &headers, leftover, move |data| {
                let collected = sink_collected.clone();
                async move {
                    collected.lock().unwrap().extend_from_slice(&data);
                    true
                }
            })
            .await;
            body = collected.lock().unwrap().clone();
        }
        let mut deliver = Vec::new();
        {
            let mut state = session_state.seq.lock().unwrap();
            state.1.insert(seq, body);
            while let Some(data) = {
                let next = state.0;
                state.1.remove(&next)
            } {
                state.0 += 1;
                deliver.push(data);
            }
        }
        for data in deliver {
            let _ = session_state.upload_tx.send(data).await;
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }
    // stream-up: chunked upload body into the session.
    let _ = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await;
    if let Some(data) = placed_data {
        let _ = session_state.upload_tx.send(data).await;
    }
    let upload_tx = session_state.upload_tx.clone();
    pump_body(&mut stream, &headers, leftover, move |data| {
        let upload_tx = upload_tx.clone();
        async move { upload_tx.send(data).await.is_ok() }
    })
    .await;
    Ok(())
}
