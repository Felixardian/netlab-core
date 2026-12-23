//! XHTTP (splithttp) client + server transport (HTTP/1.1,
//! HTTP/2 and HTTP/3), SBR extension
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
//! HTTP version (transport/v2rayxhttp/client.go
//! decideHTTPVersion): no TLS -> HTTP/1.1, REALITY -> h2, ALPN
//! exactly ["http/1.1"] -> HTTP/1.1, ALPN exactly ["h3"] ->
//! h3, anything else (including empty ALPN, which then offers
//! ["h2", "http/1.1"]) -> h2. The server accepts HTTP/1.1,
//! h2 over TLS ALPN and h2c prior knowledge on one TCP
//! listener (server.go ServeHTTP PRI handling); inbound TLS
//! ALPN exactly ["h3"] is UDP-only HTTP/3 instead (server.go
//! isH3 + ServePacket -> h3.go serveH3).
//!
//! xmux (transport/v2rayxhttp/mux.go): packet-up POSTs run over
//! a pool of reusable connections (HTTP/1.1 keep-alive or h2
//! SendRequest handles) bounded by
//! max_connections (default 3) or max_concurrency, rotating by
//! h_max_request_times / h_max_reusable_secs, idle-closed after
//! h_keep_alive_period. download_settings
//! (xhttp.go newDownloadEndpoint): the GET stream-down leg dials
//! its own server/tls/dialer with its own nested XHTTP
//! parameters; upload stays on the outer config.
//! quic_congestion/quic_up (config.go, h3.go
//! applyH3CongestionControl): ""/"bbr" -> BBR, "force-brutal"
//! -> Brutal at quic_up bytes/s, "reno" -> quic-go default
//! there, NewReno here (named deviation). h3 QUIC config
//! (h3.go buildH3Transport): idle timeout 300s
//! (const.go ConnIdleTimeout), keep-alive 10s default
//! (QuicgoH3KeepAlivePeriod) overridden by
//! xmux.h_keep_alive_period (>0 seconds, <0 off), path MTU
//! discovery off outside Linux/Windows/macOS. uTLS
//! fingerprints are ignored on h3 (client.go: QUIC handshake
//! uses the standard TLS config), as here (rustls).
//!
//! Deviations (explicit): when
//! the peer negotiates the other of h2/http/1.1 than
//! decideHTTPVersion picked (e.g. an h1-only server answering
//! the default ["h2", "http/1.1"] offer with http/1.1), the
//! negotiated version wins on that connection instead of
//! framing h2 into an h1 stream (Go's http2.Transport with a
//! custom dialer does not recheck ALPN); no negotiated ALPN
//! keeps the decided version (h2 prior knowledge over TLS).
//! The xmux pool is scoped to one logical connection (official
//! pools per outbound endpoint across logical connections) and
//! each pooled connection carries one POST at a time on both
//! versions, so max_concurrency bounds parallel POSTs rather
//! than streams per h2 connection; c_max_reuse_times is
//! therefore satisfied by construction. Server knobs:
//! sc_max_buffered_posts bounds the packet-up reassembly
//! buffer (default 30, upload_queue.go), sc_stream_up_server_secs
//! drives periodic X padding on the stream-up response
//! (default 20-80s, server.go handleStreamUp),
//! server_max_header_bytes caps request heads. user_agent
//! browser names (and the no-UA default) expand to the full
//! masquerade header set (browser.go tryDefaultHeadersWith,
//! fetch variant) with date-extrapolated versions.

use common::{msg, BoxStream, CoreError};
use option::{TlsOptions, XHttpOptions};
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// HTTP version one xhttp connection speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XHttpVersion {
    H1,
    H2,
    H3,
}

/// transport/v2rayxhttp/client.go decideHTTPVersion, from the
/// configured TLS (not the negotiated result): no TLS ->
/// HTTP/1.1; REALITY -> h2; ALPN exactly ["http/1.1"] ->
/// HTTP/1.1; ALPN exactly ["h3"] -> h3 (QUIC dial, engine
/// path); anything else -> h2.
pub fn decide_http_version(tls: Option<&TlsOptions>) -> Result<XHttpVersion, CoreError> {
    let Some(tls) = tls.filter(|t| t.enabled) else {
        return Ok(XHttpVersion::H1);
    };
    if tls.reality.as_ref().is_some_and(|r| r.enabled) {
        return Ok(XHttpVersion::H2);
    }
    match tls.alpn.as_slice() {
        [only] if only == "http/1.1" => Ok(XHttpVersion::H1),
        [only] if only == "h3" => Ok(XHttpVersion::H3),
        _ => Ok(XHttpVersion::H2),
    }
}

/// ALPN to offer for a decided version when tls.alpn is empty
/// (client.go: h2 with no configured ALPN sets
/// ["h2", "http/1.1"]). Returns None when the configured ALPN
/// stands as-is.
pub fn default_alpn(tls: &TlsOptions, decided: XHttpVersion) -> Option<Vec<String>> {
    if tls.enabled && tls.alpn.is_empty() && decided == XHttpVersion::H2 {
        Some(vec!["h2".to_string(), "http/1.1".to_string()])
    } else {
        None
    }
}

/// The version to actually speak on one connection: the
/// negotiated ALPN when the peer selected h2 or http/1.1,
/// else the decided version (no selection = prior knowledge).
/// A negotiated protocol that is neither is an explicit error
/// instead of framing HTTP into it.
pub fn effective_version(
    decided: XHttpVersion,
    negotiated_alpn: Option<&str>,
) -> Result<XHttpVersion, CoreError> {
    match negotiated_alpn {
        None => Ok(decided),
        Some("h2") => Ok(XHttpVersion::H2),
        Some("http/1.1") => Ok(XHttpVersion::H1),
        Some("h3") => Ok(XHttpVersion::H3),
        Some(other) => Err(msg(format!(
            "xhttp: unexpected negotiated ALPN {other:?}; expected h2, http/1.1 or h3"
        ))),
    }
}

/// One established HTTP/3 client connection (h3.go
/// buildH3Transport): the h3 SendRequest handle plus the QUIC
/// endpoint/connection kept alive for its lifetime. Cloning
/// shares the connection (xmux pool entries).
#[derive(Clone)]
pub struct H3Client {
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    _endpoint: std::sync::Arc<quinn::Endpoint>,
    _conn: quinn::Connection,
}

/// What one xhttp redial produced: a TCP stream with its
/// effective HTTP version (h1/h2), or an HTTP/3 connection.
pub enum XHttpDialed {
    Tcp(BoxStream, XHttpVersion),
    H3(H3Client),
}

/// Dial one HTTP/3 connection (h3.go buildH3Transport): QUIC
/// over a protected UDP socket, or over the detour packet
/// connection when given. `options` supplies
/// quic_congestion/quic_up and xmux keep-alive.
pub async fn xhttp_h3_dial(
    addr: std::net::SocketAddr,
    tls: &TlsOptions,
    server: &str,
    packet: Option<adapter::PacketConn>,
    options: &XHttpOptions,
) -> Result<H3Client, CoreError> {
    if !tls.enabled {
        return Err(msg("xhttp h3: TLS required"));
    }
    // Query-only ECH fetched before config construction
    // (common/tls/ech.go), same as the QUIC dial path.
    let resolved_ech = tls::tls::resolve_ech_query(tls, server).await?;
    let config = tls::tls::tls_client_config(
        resolved_ech.as_ref().unwrap_or(tls),
        server,
        Some(&[&rustls::version::TLS13]),
    )?;
    let mut client_config = quinn::ClientConfig::new(std::sync::Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(config)
            .map_err(|e| msg(format!("xhttp h3 tls: {e}")))?,
    ));
    let mut transport = quinn::TransportConfig::default();
    // const.go ConnIdleTimeout. quic-go MaxIncomingStreams -1
    // (no peer stream limit); quinn defaults stand here.
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(std::time::Duration::from_secs(300))
            .map_err(|_| msg("xhttp h3 idle timeout"))?,
    ));
    let keep_alive = options
        .xmux
        .as_ref()
        .map(|x| x.h_keep_alive_period)
        .unwrap_or(0);
    match keep_alive {
        0 => {
            transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
        }
        secs if secs > 0 => {
            transport.keep_alive_interval(Some(std::time::Duration::from_secs(secs as u64)));
        }
        _ => {}
    }
    // h3.go disablePathMTUDiscovery: off outside
    // Linux/Windows/macOS (Android included).
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    transport.mtu_discovery_config(None);
    // h3.go applyH3CongestionControl.
    match options.quic_congestion.as_str() {
        "" | "bbr" => {
            transport.congestion_controller_factory(std::sync::Arc::new(
                quinn::congestion::BbrConfig::default(),
            ));
        }
        "force-brutal" => {
            transport.congestion_controller_factory(std::sync::Arc::new(
                quic::brutal::BrutalConfig {
                    bps: options.quic_up.saturating_mul(8),
                    debug: false,
                    logger: None,
                    log_tag: String::new(),
                },
            ));
        }
        // SBR leaves quic-go's default sender; NewReno is the
        // closest named equivalent (deviation stated above).
        "reno" => {
            transport.congestion_controller_factory(std::sync::Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        other => return Err(msg(format!("xhttp: unknown quic_congestion: {other}"))),
    }
    client_config.transport_config(std::sync::Arc::new(transport));
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let runtime = quinn::default_runtime().ok_or_else(|| msg("xhttp h3: no runtime"))?;
    let socket: std::sync::Arc<dyn quinn::AsyncUdpSocket> = match packet {
        Some(packet) => std::sync::Arc::new(quic::quic::PacketConnSocket::new(packet, bind)),
        None => std::sync::Arc::new(quic::quic::UdpSocketWrapper(std::sync::Arc::new(
            net::bind_udp(bind).await?,
        ))),
    };
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .map_err(|e| msg(format!("xhttp h3 endpoint: {e}")))?;
    endpoint.set_default_client_config(client_config);
    let server_name = tls
        .server_name
        .clone()
        .unwrap_or_else(|| server.to_string());
    let connecting = endpoint
        .connect(addr, &server_name)
        .map_err(|e| msg(format!("xhttp h3 connect: {e}")))?;
    let conn = tokio::time::timeout(std::time::Duration::from_secs(10), connecting)
        .await
        .map_err(|_| msg(format!("xhttp h3 handshake timeout to {addr}")))?
        .map_err(|e| msg(format!("xhttp h3 connect: {e}")))?;
    let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| msg(format!("xhttp h3 handshake: {e}")))?;
    runtime::spawn_scoped(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    Ok(H3Client {
        send_request,
        _endpoint: std::sync::Arc::new(endpoint),
        _conn: conn,
    })
}

type H3SendHalf = h3::client::RequestStream<h3_quinn::SendStream<bytes::Bytes>, bytes::Bytes>;
type H3RecvHalf = h3::client::RequestStream<h3_quinn::RecvStream, bytes::Bytes>;

/// Send one h3 request; returns the split halves so upload
/// and download pump concurrently (stream-one / stream-up).
async fn h3_send_request(
    client: &mut H3Client,
    req: &XHttpRequest,
    content_length: Option<usize>,
) -> Result<(H3SendHalf, H3RecvHalf), CoreError> {
    let request = req.to_h2(content_length)?;
    let stream = client
        .send_request
        .send_request(request)
        .await
        .map_err(|e| msg(format!("xhttp transport: h3 send request: {e}")))?;
    Ok(stream.split())
}

/// Pump an h3 response body into app writes (response head
/// already read by the caller).
async fn pump_download_h3(
    mut recv: H3RecvHalf,
    mut app_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    use bytes::Buf;
    while let Ok(Some(mut data)) = recv.recv_data().await {
        let chunk = data.copy_to_bytes(data.remaining());
        if app_wr.write_all(&chunk).await.is_err() {
            return;
        }
    }
    let _ = app_wr.shutdown().await;
}

fn spawn_upload_h3(
    mut app_rd: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut send: H3SendHalf,
    // Keeps the QUIC endpoint/connection alive for the
    // upload's lifetime; dropping H3Client closes it.
    guard: Option<H3Client>,
) {
    runtime::spawn_scoped(async move {
        let _guard = guard;
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send
                        .send_data(bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = send.finish().await;
    });
}

/// Drain an h3 response we do not read (stream-up upload leg).
fn spawn_drain_h3(mut recv: H3RecvHalf, guard: Option<H3Client>) {
    runtime::spawn_scoped(async move {
        let _guard = guard;
        if recv.recv_response().await.is_ok() {
            while let Ok(Some(_)) = recv.recv_data().await {}
        }
    });
}

fn rand_range(range: (i64, i64), default: (i64, i64)) -> i64 {
    let (from, to) = if range == (0, 0) { default } else { range };
    if to <= from {
        return from;
    }
    // F-X7: 16-bit randomness truncated wide ranges
    // (width > 65536 never reached the top); draw 64 bits.
    let bytes = tls::tls13::rand_bytes(8);
    let draw = u64::from_le_bytes(bytes.try_into().unwrap()) as u128;
    let width = (to as i128 - from as i128 + 1) as u128;
    from + (draw % width) as i64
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
            let bytes = tls::tls13::rand_bytes(length);
            return bytes
                .iter()
                .map(|b| table.as_bytes()[*b as usize % table.len()] as char)
                .collect();
        }
    }
    let b = tls::tls13::rand_bytes(16);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6] & 0x0f, b[7], (b[8] & 0x3f) | 0x80, b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Percent-encode one path segment / query component
/// (Go url.PathEscape/QueryEscape surface): unreserved
/// bytes pass, everything else %XX. Session ids from a
/// custom table and configured keys can otherwise inject
/// path/query structure (F-X5).
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = if bytes[i] == b'%' && i + 2 < bytes.len() {
            u8::from_str_radix(&value[i + 1..i + 3], 16).ok()
        } else {
            None
        };
        if let Some(hex) = hex {
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// F-X5: config values (subscription-supplied host/path/
/// headers/keys) were spliced raw into the h1 request head;
/// a CRLF injected arbitrary request lines (C-TR-5 fixed
/// ws/httpupgrade, xhttp was uncovered; h2/h3 error via the
/// http crate, h1 did not). Validate the same surface Go's
/// http.Request write rejects.
fn validate_request(request: &XHttpRequest) -> Result<(), CoreError> {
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
    if !valid_token(&request.method) {
        return Err(msg(format!("xhttp: invalid method {:?}", request.method)));
    }
    if request.host.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(msg(format!("xhttp: invalid host {:?}", request.host)));
    }
    if request.path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(msg(format!("xhttp: invalid path {:?}", request.path)));
    }
    for (k, v) in &request.headers {
        if !valid_token(k) {
            return Err(msg(format!("xhttp: invalid header field name {k:?}")));
        }
        if !valid_field(v) {
            return Err(msg(format!("xhttp: invalid header field value for {k:?}")));
        }
    }
    for (k, v) in &request.cookies {
        if !valid_token(k) {
            return Err(msg(format!("xhttp: invalid cookie name {k:?}")));
        }
        if !valid_field(v) || v.contains(';') {
            return Err(msg(format!("xhttp: invalid cookie value for {k:?}")));
        }
    }
    Ok(())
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
            out.path_suffix.push_str(&percent_encode(value));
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
        let mut value: Vec<u8> = tls::tls13::rand_bytes(n)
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

/// One structured xhttp request (config.go fillStreamRequest /
/// fillPacketRequest + applyMetaToRequest + xpadding): rendered
/// as an HTTP/1.1 head or an h2 request depending on the
/// connection version. `path` carries path + query; cookies
/// stay separate so each version joins them its own way.
struct XHttpRequest {
    method: String,
    host: String,
    path: String,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
}

impl XHttpRequest {
    /// HTTP/1.1 request head. `chunked` for long upload bodies,
    /// `content_length` for packet-up bodies.
    fn to_h1(&self, chunked: bool, content_length: Option<usize>) -> String {
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            self.method, self.path, self.host
        );
        for (k, v) in &self.headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if chunked {
            req.push_str("Transfer-Encoding: chunked\r\n");
        }
        if let Some(len) = content_length {
            req.push_str(&format!("Content-Length: {len}\r\n"));
        }
        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            req.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        req.push_str("\r\n");
        req
    }

    /// h2 request: :method/:path/:authority pseudo-headers via
    /// the URI, headers through sanitize_h2_headers (Go's
    /// http2 transport drops connection-specific fields),
    /// cookies joined into one Cookie field. `content_length`
    /// is set after sanitizing (which strips it) for
    /// known-length packet-up bodies, like Go's ContentLength.
    fn to_h2(&self, content_length: Option<usize>) -> Result<http::Request<()>, CoreError> {
        // Bare IPv6 literal hosts need brackets in a URI
        // authority; host:port and names pass through.
        let authority = if self.host.matches(':').count() > 1 && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut headers = self.headers.clone();
        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.push(("Cookie".to_string(), cookie));
        }
        let mut builder = http::Request::builder()
            .method(self.method.as_str())
            .uri(format!("https://{authority}{}", self.path));
        for (k, v) in crate::stream::sanitize_h2_headers(&headers) {
            builder = builder.header(k.as_str(), v.as_str());
        }
        if let Some(len) = content_length {
            builder = builder.header(http::header::CONTENT_LENGTH, len.to_string());
        }
        builder
            .body(())
            .map_err(|e| msg(format!("xhttp transport: build h2 request: {e}")))
    }
}

/// Browser masquerade header sets (browser.go
/// applyMasqueradedHeaders + tryDefaultHeadersWith, fetch
/// variant): no User-Agent -> chrome set; a browser name
/// (chrome/firefox/safari/edge/curl/golang) -> that set with
/// the UA replaced; a literal UA is untouched. Versions are
/// extrapolated from the date with a per-machine stable
/// offset (hostname/os/arch/cpu FNV seed), as upstream.
fn apply_browser_headers(headers: &mut Vec<(String, String)>) {
    let ua = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.clone());
    let browser = match ua.as_deref() {
        None => "chrome",
        Some(name @ ("chrome" | "firefox" | "safari" | "edge" | "curl" | "golang")) => name,
        Some(_) => return,
    };
    let set = |headers: &mut Vec<(String, String)>, name: &str, value: String| {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.to_string(), value));
    };
    let set_if_absent = |headers: &mut Vec<(String, String)>, name: &str, value: &str| {
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
            headers.push((name.to_string(), value.to_string()));
        }
    };
    let versions = browser_versions();
    match browser {
        "chrome" | "edge" => {
            let fork = if browser == "chrome" {
                "Google Chrome"
            } else {
                "Microsoft Edge"
            };
            set(headers, "Sec-CH-UA", greased_ch_ua(versions.chrome, fork));
            set(headers, "Sec-CH-UA-Mobile", "?0".into());
            set(headers, "Sec-CH-UA-Platform", "\"Windows\"".into());
            set(headers, "DNT", "1".into());
            let ua = if browser == "chrome" {
                versions.chrome_ua.clone()
            } else {
                format!("{} Edg/{}.0.0.0", versions.chrome_ua, versions.chrome)
            };
            set(headers, "User-Agent", ua);
            set(headers, "Accept-Language", "en-US,en;q=0.9".into());
        }
        "firefox" => {
            set(headers, "User-Agent", versions.firefox_ua.clone());
            set(headers, "DNT", "1".into());
            set(headers, "Accept-Language", "en-US,en;q=0.5".into());
        }
        "safari" => {
            set(headers, "User-Agent", versions.safari_ua.clone());
            set(headers, "Accept-Language", "en-US,en;q=0.9".into());
        }
        "curl" => {
            set(headers, "User-Agent", versions.curl_ua.clone());
            return;
        }
        _ => {
            // golang: expose the default Go UA (no header here;
            // the h1/h2/h3 stacks add their own defaults).
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("user-agent"));
            return;
        }
    }
    // fetch variant.
    set(headers, "Sec-Fetch-Mode", "cors".into());
    set(headers, "Sec-Fetch-Dest", "empty".into());
    set(headers, "Sec-Fetch-Site", "same-origin".into());
    let priority = match browser {
        "chrome" | "edge" => "u=1, i",
        "firefox" => "u=4",
        _ => "u=3, i",
    };
    set_if_absent(headers, "Priority", priority);
    set_if_absent(headers, "Cache-Control", "no-cache");
    set_if_absent(headers, "Pragma", "no-cache");
    set_if_absent(headers, "Accept", "*/*");
}

struct BrowserVersions {
    chrome: i64,
    chrome_ua: String,
    firefox_ua: String,
    safari_ua: String,
    curl_ua: String,
}

fn browser_versions() -> &'static BrowserVersions {
    static VERSIONS: std::sync::OnceLock<BrowserVersions> = std::sync::OnceLock::new();
    VERSIONS.get_or_init(|| {
        // Stable per-machine seed (browser.go getRandomizer).
        let hostname = std::fs::read_to_string("/etc/hostname")
            .unwrap_or_default()
            .trim()
            .to_string();
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let mut hash: u64 = 0xcbf29ce484222325;
        for byte in format!(
            "{hostname}{}{}{cpus}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
        .bytes()
        {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        // xorshift64* floats in [0,1), consumed in a fixed order.
        let mut state = hash | 1;
        let mut next_float = move || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            (state.wrapping_mul(0x2545F4914F6CDD1D) >> 11) as f64 / (1u64 << 53) as f64
        };
        let days = |year: i64, month: u32, day: u32| -> i64 {
            let now_days = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| (d.as_secs() / 86400) as i64)
                .unwrap_or(0);
            now_days - days_from_civil(year, month, day)
        };
        // Chrome 144 on 2026-01-13, ~35 days per major.
        let chrome_diff = (days(2026, 1, 13) - 35) - (next_float().powi(2) * 105.0).floor() as i64;
        let chrome = 144 + chrome_diff / 35;
        // curl 8.0.0 on 2023-03-20, ~57 days per minor.
        let curl_diff = (days(2023, 3, 20) - 60) - (next_float().powi(2) * 165.0).floor() as i64;
        let curl_ua = format!("curl/8.{}.0", curl_diff / 57);
        // Firefox 128 on 2024-07-29, ~30 days per major.
        let firefox_diff = days(2024, 7, 29) - 25 - (next_float().powi(2) * 50.0).floor() as i64;
        let firefox = firefox_diff / 30 + 128;
        // Safari: yearly major each late September.
        let safari = safari_version(next_float().powi(3));
        BrowserVersions {
            chrome,
            chrome_ua: format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome}.0.0.0 Safari/537.36"
            ),
            firefox_ua: format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{firefox}.0) Gecko/20100101 Firefox/{firefox}.0"
            ),
            safari_ua: format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{safari} Safari/605.1.15"
            ),
            curl_ua,
        }
    })
}

/// Days since Unix epoch for a civil date (Howard Hinnant's
/// algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn safari_version(delay_fraction: f64) -> String {
    const MINOR: [i64; 25] = [
        0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 5, 6, 6, 6,
    ];
    let now_days = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as i64)
        .unwrap_or(0);
    // Release year from the civil date (approx via days).
    let mut year = 1970 + now_days / 365;
    while days_from_civil(year + 1, 1, 1) <= now_days {
        year += 1;
    }
    while days_from_civil(year, 1, 1) > now_days {
        year -= 1;
    }
    let delayed = (delay_fraction * 75.0).floor() as i64;
    let mut release_year = year;
    let mut split = days_from_civil(release_year, 9, 23) + delayed;
    if now_days < split {
        release_year -= 1;
        split = days_from_civil(release_year, 9, 23) + delayed;
    }
    let index = (((now_days - split) * 86400) / 1296000).clamp(0, 24) as usize;
    format!("{}.{}", release_year - 1999, MINOR[index])
}

/// Chromium Sec-CH-UA GREASE brand list (browser.go).
fn greased_ch_ua(major: i64, fork: &str) -> String {
    const GREASE: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
    const VERSIONS: [&str; 3] = ["8", "99", "24"];
    let seed = major.unsigned_abs() as usize;
    let invalid = format!(
        "\"Not{}A{}Brand\";v=\"{}\"",
        GREASE[seed % GREASE.len()],
        GREASE[(seed + 1) % GREASE.len()],
        VERSIONS[seed % VERSIONS.len()]
    );
    let brands = [
        invalid,
        format!("\"Chromium\";v=\"{major}\""),
        format!("\"{fork}\";v=\"{major}\""),
    ];
    const SHUFFLE: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let order = SHUFFLE[seed % SHUFFLE.len()];
    let mut shuffled = vec![String::new(); 3];
    for (i, brand) in brands.into_iter().enumerate() {
        shuffled[order[i]] = brand;
    }
    shuffled.join(", ")
}

#[allow(clippy::too_many_arguments)]
/// Default meta keys (splithttp config.go
/// GetNormalizedSessionKey/SeqKey and uplink data key
/// defaults): header placement uses X-* names, query/cookie
/// use x_* names. Client and server must agree (F-X1: the
/// server defaulted uplink data to x_data for header
/// placement too, silently dropping the payload).
fn default_meta_key(
    placement: &str,
    header_key: &'static str,
    other_key: &'static str,
) -> &'static str {
    if placement == "header" {
        header_key
    } else {
        other_key
    }
}

fn uplink_data_key(options: &XHttpOptions) -> String {
    if options.uplink_data_key.is_empty() {
        default_meta_key(&options.uplink_data_placement, "X-Data", "x_data").to_string()
    } else {
        options.uplink_data_key.clone()
    }
}

/// Header/cookie uplink payload encoding (splithttp
/// config.go GetRequestHeaderWithPayload /
/// GetRequestCookiesWithPayload): base64url split into
/// `<key>-0`, `<key>-1`, ... headers or `<key>_0`, ...
/// cookies, chunk size random in uplink_chunk_size
/// (default header 3000-4000, cookie 2048-3072, minimum 64).
fn uplink_data_headers(options: &XHttpOptions, payload: &[u8]) -> Vec<(String, String)> {
    let key = uplink_data_key(options);
    let encoded = crate::stream::base64_url_encode(payload);
    let default_range = if options.uplink_data_placement == "cookie" {
        (2048, 3072)
    } else {
        (3000, 4000)
    };
    let range = if options.uplink_chunk_size == (0, 0) {
        default_range
    } else if options.uplink_chunk_size.0 < 64 {
        (64, options.uplink_chunk_size.1.max(64))
    } else {
        options.uplink_chunk_size
    };
    let mut chunks: Vec<String> = Vec::new();
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let size = (rand_range(range, default_range).max(1) as usize).min(rest.len());
        chunks.push(rest[..size].to_string());
        rest = &rest[size..];
    }
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    if options.uplink_data_placement == "cookie" {
        let cookie = chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| format!("{key}_{i}={chunk}"))
            .collect::<Vec<_>>()
            .join("; ");
        vec![("Cookie".to_string(), cookie)]
    } else {
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, chunk)| (format!("{key}-{i}"), chunk))
            .collect()
    }
}

fn build_request(
    options: &XHttpOptions,
    method: &str,
    host: &str,
    session: Option<&str>,
    seq: Option<u64>,
    content_type: Option<&str>,
    extra_headers: &[(String, String)],
) -> Result<XHttpRequest, CoreError> {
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
            default_meta_key(&options.session_placement, "X-Session", "x_session"),
            session,
            &mut placement,
        )?;
    }
    if let Some(seq) = seq {
        place(
            &options.seq_placement,
            &options.seq_key,
            default_meta_key(&options.seq_placement, "X-Seq", "x_seq"),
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
        query.push(format!("{}={}", percent_encode(k), percent_encode(v)));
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
    let mut headers: Vec<(String, String)> = Vec::new();
    headers.extend(padding_headers);
    if let Some(content_type) = content_type {
        headers.push(("Content-Type".to_string(), content_type.to_string()));
    }
    for (k, v) in options
        .headers
        .iter()
        .chain(placement.headers.iter())
        .chain(extra_headers.iter())
    {
        headers.push((k.clone(), v.clone()));
    }
    // config.go: user_agent fills User-Agent only when headers
    // carry none; then tryDefaultHeadersWith(fetch) expands a
    // browser name (or the missing-UA default, chrome) into
    // the full masquerade set. A literal UA is left untouched.
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        && !options.user_agent.is_empty()
    {
        headers.push(("User-Agent".to_string(), options.user_agent.clone()));
    }
    apply_browser_headers(&mut headers);
    placement.cookies.extend(padding_cookies);
    let request = XHttpRequest {
        method: method.to_string(),
        host: host.to_string(),
        path,
        headers,
        cookies: placement.cookies,
    };
    validate_request(&request)?;
    Ok(request)
}

fn pick_host(options: &XHttpOptions, fallback: &str) -> String {
    if options.host.is_empty() {
        fallback.to_string()
    } else {
        options.host[(tls::tls13::rand_bytes(1)[0] as usize) % options.host.len()].clone()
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

/// Send one h2 request on a ready SendRequest handle.
/// `end_stream` for bodyless requests (GET download, packet-up
/// with header/cookie placement); long uploads and packet-up
/// bodies follow as DATA frames on the returned SendStream.
async fn h2_send_request(
    send_request: &mut h2::client::SendRequest<bytes::Bytes>,
    req: &XHttpRequest,
    content_length: Option<usize>,
    end_stream: bool,
) -> Result<(h2::client::ResponseFuture, h2::SendStream<bytes::Bytes>), CoreError> {
    let request = req.to_h2(content_length)?;
    // ready() consumes and returns the handle; swap in a clone
    // so the caller's handle stays usable for the next request
    // on the same connection (xmux pool reuse).
    let ready = std::mem::replace(send_request, send_request.clone())
        .ready()
        .await
        .map_err(|e| msg(format!("xhttp transport: h2 connection not ready: {e}")))?;
    let mut ready = ready;
    let (response, send_stream) = ready
        .send_request(request, end_stream)
        .map_err(|e| msg(format!("xhttp transport: h2 send request: {e}")))?;
    *send_request = ready;
    Ok((response, send_stream))
}

/// Pump an h2 response body into app writes, releasing flow
/// control capacity as data is consumed.
async fn pump_download_h2(
    mut recv_stream: h2::RecvStream,
    mut app_wr: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    while let Some(Ok(data)) = recv_stream.data().await {
        let _ = recv_stream.flow_control().release_capacity(data.len());
        if app_wr.write_all(&data).await.is_err() {
            return;
        }
    }
    let _ = app_wr.shutdown().await;
}

/// Pump app writes into an h2 request body (stream-one /
/// stream-up upload leg), ending the stream at app EOF.
fn spawn_upload_h2(
    mut app_rd: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut send_stream: h2::SendStream<bytes::Bytes>,
) {
    runtime::spawn_scoped(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send_stream
                        .send_data(bytes::Bytes::copy_from_slice(&buf[..n]), false)
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = send_stream.send_data(bytes::Bytes::new(), true);
    });
}

/// Drain an h2 response we do not read (stream-up upload leg:
/// the 200 head, then padding/empty body until upload ends).
fn spawn_drain_h2(response: h2::client::ResponseFuture) {
    runtime::spawn_scoped(async move {
        if let Ok(response) = response.await {
            let mut body = response.into_body();
            while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
            }
        }
    });
}

/// stream-one over an existing stream (also auto fallback).
/// `version` is the effective version for this connection
/// (decide_http_version + negotiated ALPN, resolved by the
/// caller that dialed TLS).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn xhttp_wrap(
    stream: BoxStream,
    options: &XHttpOptions,
    fallback_host: &str,
    version: XHttpVersion,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        xhttp_wrap_inner(stream, options, fallback_host, version).await?,
        underlay_fd,
    ))
}

async fn xhttp_wrap_inner(
    mut stream: BoxStream,
    options: &XHttpOptions,
    fallback_host: &str,
    version: XHttpVersion,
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
        &download_accept(options),
    )?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (app_rd, app_wr) = tokio::io::split(bridge);
    if version == XHttpVersion::H2 {
        let mut send_request = crate::stream::h2_client(stream, "", "").await?;
        let (response, send_stream) = h2_send_request(&mut send_request, &req, None, false).await?;
        spawn_upload_h2(app_rd, send_stream);
        // Response head read in the download pump so upload can
        // proceed concurrently (client.go openStream returns at
        // GotConn, before the response).
        runtime::spawn_scoped(async move {
            match response.await {
                Ok(response) if response.status().is_success() => {
                    pump_download_h2(response.into_body(), app_wr).await;
                }
                _ => {
                    let mut app_wr = app_wr;
                    let _ = app_wr.shutdown().await;
                }
            }
        });
        return Ok(Box::pin(app));
    }
    stream.write_all(req.to_h1(true, None).as_bytes()).await?;
    // Response head arrives after server accepts; read it in the
    // download pump so upload can proceed concurrently. But the
    // caller expects dial completion; Xray stream-one also returns
    // before response. We still surface immediate rejection by
    // peeking with a short timeout is racy, so just bridge.
    let mut app_rd = app_rd;
    let (mut rd, mut wr) = tokio::io::split(stream);
    runtime::spawn_scoped(async move {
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
    runtime::spawn_scoped(async move {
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

/// stream-one over an HTTP/3 connection: one request stream,
/// DATA frames up + down.
pub async fn xhttp_wrap_h3(
    mut client: H3Client,
    options: &XHttpOptions,
    fallback_host: &str,
) -> Result<BoxStream, CoreError> {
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
        &download_accept(options),
    )?;
    let (send, mut recv) = h3_send_request(&mut client, &req, None).await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (app_rd, app_wr) = tokio::io::split(bridge);
    spawn_upload_h3(app_rd, send, Some(client));
    runtime::spawn_scoped(async move {
        match recv.recv_response().await {
            Ok(response) if response.status().is_success() => {
                pump_download_h3(recv, app_wr).await;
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

/// One pooled connection for packet-up POSTs (mux.go
/// xmuxClient: leftRequests + unreusableAt): an HTTP/1.1
/// keep-alive stream or an h2 SendRequest handle (packet-up
/// POST = one h2 stream on it).
enum PooledTransport {
    H1(BoxStream),
    H2(h2::client::SendRequest<bytes::Bytes>),
    H3(H3Client),
}

struct PooledConn {
    transport: PooledTransport,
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

/// stream-up / packet-up / auto (and stream-one) with redial
/// closures producing a fresh connection per HTTP request: a
/// tls-wrapped TCP stream plus its effective HTTP version, or
/// an HTTP/3 connection when the leg decided h3. `download_dial`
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
    Fut: Future<Output = Result<XHttpDialed, CoreError>>,
    G: FnMut() -> Gut + Send + 'static,
    Gut: Future<Output = Result<XHttpDialed, CoreError>>,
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
        return match dial().await? {
            XHttpDialed::Tcp(stream, version) => {
                xhttp_wrap(stream, options, fallback_host, version).await
            }
            XHttpDialed::H3(client) => xhttp_wrap_h3(client, options, fallback_host).await,
        };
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
    let download_dialed = match download_dial {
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
        &download_accept(&download_options),
    )?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, app_wr) = tokio::io::split(bridge);
    if let XHttpDialed::H3(mut client) = download_dialed {
        let (mut send, mut recv) = h3_send_request(&mut client, &req, None).await?;
        send.finish()
            .await
            .map_err(|e| msg(format!("xhttp transport: download h3 finish: {e}")))?;
        let response = recv
            .recv_response()
            .await
            .map_err(|e| msg(format!("xhttp transport: download h3 response: {e}")))?;
        if !response.status().is_success() {
            return Err(msg(format!(
                "xhttp transport: download unexpected status {}",
                response.status()
            )));
        }
        runtime::spawn_scoped(async move {
            let _client = client;
            pump_download_h3(recv, app_wr).await;
        });
    } else if let XHttpDialed::Tcp(download_stream, XHttpVersion::H2) = download_dialed {
        let mut send_request = crate::stream::h2_client(download_stream, "", "").await?;
        let (response, _send_stream) = h2_send_request(&mut send_request, &req, None, true).await?;
        let response = response
            .await
            .map_err(|e| msg(format!("xhttp transport: download h2 response: {e}")))?;
        if !response.status().is_success() {
            return Err(msg(format!(
                "xhttp transport: download unexpected status {}",
                response.status()
            )));
        }
        runtime::spawn_scoped(async move {
            pump_download_h2(response.into_body(), app_wr).await;
        });
    } else if let XHttpDialed::Tcp(mut download_stream, _) = download_dialed {
        download_stream
            .write_all(req.to_h1(false, None).as_bytes())
            .await?;
        let (status, headers, leftover) = read_response_head(&mut download_stream).await?;
        if !(200..300).contains(&status) {
            return Err(msg(format!(
                "xhttp transport: download unexpected status {status}"
            )));
        }
        runtime::spawn_scoped(async move {
            pump_download(download_stream, &headers, leftover, app_wr).await;
        });
    }

    let method = if options.uplink_http_method.is_empty() {
        "POST".to_string()
    } else {
        options.uplink_http_method.clone()
    };
    if mode == "stream-up" {
        let upload_dialed = dial().await?;
        let req = build_request(
            &options,
            &method,
            &host,
            Some(&session),
            None,
            upload_content_type(&options),
            &[],
        )?;
        if let XHttpDialed::H3(mut client) = upload_dialed {
            let (send, recv) = h3_send_request(&mut client, &req, None).await?;
            spawn_drain_h3(recv, None);
            spawn_upload_h3(app_rd, send, Some(client));
            return Ok(Box::pin(app));
        }
        let (mut upload, upload_version) = match upload_dialed {
            XHttpDialed::Tcp(stream, version) => (stream, version),
            XHttpDialed::H3(_) => unreachable!(),
        };
        if upload_version == XHttpVersion::H2 {
            let mut send_request = crate::stream::h2_client(upload, "", "").await?;
            let (response, send_stream) =
                h2_send_request(&mut send_request, &req, None, false).await?;
            spawn_drain_h2(response);
            spawn_upload_h2(app_rd, send_stream);
            return Ok(Box::pin(app));
        }
        upload.write_all(req.to_h1(true, None).as_bytes()).await?;
        runtime::spawn_scoped(async move {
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
        let min_interval_ms = rand_range(options.sc_min_posts_interval_ms, (30, 30)).max(0) as u64;
        let data_placement = options.uplink_data_placement.clone();
        let limits = xmux_limits(&options);
        // The packet-up dials run on a dedicated thread;
        // carry this engine's scope across (cert store /
        // NTP clock for the TLS legs it dials).
        let scope = runtime::current_engine_scope();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("xhttp packet-up runtime");
            let local = tokio::task::LocalSet::new();
            local.block_on(
                &runtime,
                runtime::with_engine_scope_opt_local(scope, async move {
                    let dial = std::rc::Rc::new(std::cell::RefCell::new(dial));
                    let pool: std::rc::Rc<std::cell::RefCell<Vec<PooledConn>>> =
                        std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                    let semaphore =
                        std::sync::Arc::new(tokio::sync::Semaphore::new(limits.parallel));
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
                            let take = n - offset;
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
                            let h_max_request_times = limits.h_max_request_times;
                            let h_max_reusable_secs = limits.h_max_reusable_secs;
                            let idle_timeout = limits.idle_timeout;
                            runtime::spawn_local_scoped(async move {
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
                                        let Ok(dialed) = dial_future.await else {
                                            failed.set(true);
                                            return;
                                        };
                                        let transport = match dialed {
                                            XHttpDialed::H3(client) => PooledTransport::H3(client),
                                            XHttpDialed::Tcp(stream, XHttpVersion::H2) => {
                                                match crate::stream::h2_client(stream, "", "").await
                                                {
                                                    Ok(send_request) => {
                                                        PooledTransport::H2(send_request)
                                                    }
                                                    Err(_) => {
                                                        failed.set(true);
                                                        return;
                                                    }
                                                }
                                            }
                                            XHttpDialed::Tcp(stream, _) => {
                                                PooledTransport::H1(stream)
                                            }
                                        };
                                        let left_requests = rand_range(h_max_request_times, (0, 0));
                                        let reusable_secs = rand_range(h_max_reusable_secs, (0, 0));
                                        PooledConn {
                                            transport,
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
                                        "header" | "cookie" => {
                                            (uplink_data_headers(&options, &payload), Vec::new())
                                        }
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
                                    &extra,
                                ) else {
                                    failed.set(true);
                                    return;
                                };
                                conn.left_requests -= 1;
                                // One packet-up POST: an h2 stream
                                // on the pooled connection, or an
                                // HTTP/1.1 request on the keep-alive
                                // stream. Keep the connection for
                                // reuse after a drained 200 unless
                                // the server asked to close it.
                                let reusable = match &mut conn.transport {
                                    PooledTransport::H2(send_request) => {
                                        let sent = h2_send_request(
                                            send_request,
                                            &req,
                                            Some(body.len()),
                                            body.is_empty(),
                                        )
                                        .await;
                                        let Ok((response, mut send_stream)) = sent else {
                                            failed.set(true);
                                            return;
                                        };
                                        if !body.is_empty()
                                            && send_stream
                                                .send_data(bytes::Bytes::from(body), true)
                                                .is_err()
                                        {
                                            failed.set(true);
                                            return;
                                        }
                                        match response.await {
                                            Ok(response) if response.status().is_success() => {
                                                let mut resp_body = response.into_body();
                                                let mut drained = true;
                                                while let Some(data) = resp_body.data().await {
                                                    match data {
                                                        Ok(data) => {
                                                            let _ = resp_body
                                                                .flow_control()
                                                                .release_capacity(data.len());
                                                        }
                                                        Err(_) => {
                                                            drained = false;
                                                            break;
                                                        }
                                                    }
                                                }
                                                drained
                                            }
                                            _ => {
                                                failed.set(true);
                                                return;
                                            }
                                        }
                                    }
                                    PooledTransport::H3(client) => {
                                        let sent =
                                            h3_send_request(client, &req, Some(body.len())).await;
                                        let Ok((mut send, mut recv)) = sent else {
                                            failed.set(true);
                                            return;
                                        };
                                        if !body.is_empty()
                                            && send
                                                .send_data(bytes::Bytes::from(body))
                                                .await
                                                .is_err()
                                        {
                                            failed.set(true);
                                            return;
                                        }
                                        if send.finish().await.is_err() {
                                            failed.set(true);
                                            return;
                                        }
                                        match recv.recv_response().await {
                                            Ok(response) if response.status().is_success() => {
                                                let mut drained = true;
                                                loop {
                                                    match recv.recv_data().await {
                                                        Ok(Some(_)) => {}
                                                        Ok(None) => break,
                                                        Err(_) => {
                                                            drained = false;
                                                            break;
                                                        }
                                                    }
                                                }
                                                drained
                                            }
                                            _ => {
                                                failed.set(true);
                                                return;
                                            }
                                        }
                                    }
                                    PooledTransport::H1(stream) => {
                                        if stream
                                            .write_all(
                                                req.to_h1(false, Some(body.len())).as_bytes(),
                                            )
                                            .await
                                            .is_err()
                                            || stream.write_all(&body).await.is_err()
                                        {
                                            failed.set(true);
                                            return;
                                        }
                                        match read_response_head(stream).await {
                                            Ok((status, headers, leftover)) => {
                                                if !(200..300).contains(&status) {
                                                    failed.set(true);
                                                    return;
                                                }
                                                let close = headers.iter().any(|(k, v)| {
                                                    k == "connection"
                                                        && v.to_ascii_lowercase().contains("close")
                                                });
                                                // Drain a content-length
                                                // body before reuse.
                                                let mut remaining = headers
                                                    .iter()
                                                    .find(|(k, _)| k == "content-length")
                                                    .and_then(|(_, v)| v.parse::<usize>().ok())
                                                    .unwrap_or(0)
                                                    .saturating_sub(leftover.len());
                                                let mut drain = [0u8; 4096];
                                                while remaining > 0 {
                                                    match stream.read(&mut drain).await {
                                                        Ok(0) | Err(_) => {
                                                            remaining = usize::MAX;
                                                            break;
                                                        }
                                                        Ok(n) => {
                                                            remaining = remaining.saturating_sub(n);
                                                        }
                                                    }
                                                }
                                                !close && remaining == 0
                                            }
                                            Err(_) => {
                                                failed.set(true);
                                                return;
                                            }
                                        }
                                    }
                                };
                                if reusable && conn.reusable(idle_timeout) {
                                    conn.last_used = std::time::Instant::now();
                                    pool.borrow_mut().push(conn);
                                }
                            });
                        }
                    }
                    // Let in-flight POSTs finish before dropping the
                    // pool (their data is already sequenced).
                    let _ = semaphore.acquire_many(limits.parallel as u32).await;
                }),
            );
        });
    }
    Ok(Box::pin(app))
}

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

struct XHttpSession {
    upload_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    seq: std::sync::Mutex<(u64, std::collections::BTreeMap<u64, Vec<u8>>)>,
    /// sc_max_buffered_posts (config.go default 30).
    max_buffered_posts: usize,
    last_activity: std::sync::Mutex<std::time::Instant>,
}

impl XHttpSession {
    fn touch(&self) {
        *self.last_activity.lock().unwrap() = std::time::Instant::now();
    }
    fn expired(&self) -> bool {
        self.last_activity.lock().unwrap().elapsed() > SESSION_IDLE_TTL
    }
}

/// Idle bound for registry entries (see registry comment).
const SESSION_IDLE_TTL: std::time::Duration = std::time::Duration::from_secs(600);

fn session_key(scope: &str, base: &str, session_id: &str) -> String {
    format!("{scope}\0{base}\0{session_id}")
}

fn reap_expired_sessions(
    sessions: &mut std::collections::HashMap<String, std::sync::Arc<XHttpSession>>,
) {
    sessions.retain(|_, session| !session.expired());
}

fn remove_session(key: &str) {
    xhttp_sessions().lock().unwrap().remove(key);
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

/// Configured base path, normalized (no query, no trailing
/// slash; empty for root).
fn server_base(options: &XHttpOptions) -> String {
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
fn extract_session_seq(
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
fn placed_uplink_data(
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
fn max_each_post_bytes(options: &XHttpOptions) -> usize {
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
fn register_session(
    key: &str,
    options: &XHttpOptions,
    handler: &crate::stream::H2StreamHandler,
) -> Option<tokio::io::ReadHalf<tokio::io::DuplexStream>> {
    {
        let mut sessions = xhttp_sessions().lock().unwrap();
        reap_expired_sessions(&mut sessions);
        if sessions.contains_key(key) {
            return None;
        }
    }
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (bridge_rd, mut bridge_wr) = tokio::io::split(bridge);
    let (upload_tx, mut upload_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    runtime::spawn_scoped(async move {
        while let Some(data) = upload_rx.recv().await {
            if bridge_wr.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = bridge_wr.shutdown().await;
    });
    xhttp_sessions().lock().unwrap().insert(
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
    let handler = handler.clone();
    runtime::spawn_scoped(async move {
        handler(Box::pin(app), None).await;
    });
    Some(bridge_rd)
}

fn lookup_session(key: &str) -> Option<std::sync::Arc<XHttpSession>> {
    let mut sessions = xhttp_sessions().lock().unwrap();
    reap_expired_sessions(&mut sessions);
    let session = sessions.get(key).cloned()?;
    session.touch();
    Some(session)
}

/// packet-up delivery: buffer by seq, forward the in-order
/// run. Out-of-order buffering beyond sc_max_buffered_posts
/// tears the session down (upload_queue.go Read: "packet
/// queue is too large").
async fn deliver_packet(session: &XHttpSession, seq: u64, body: Vec<u8>) -> Result<(), CoreError> {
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
fn validate_server_request(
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

fn extract_padding(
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
fn stream_up_padding(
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

fn stream_up_interval(range: (i64, i64)) -> std::time::Duration {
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

async fn xhttp_serve_h1(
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
            let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge);
            let handler = handler.clone();
            runtime::spawn_scoped(async move {
                handler(Box::pin(app), None).await;
            });
            stream.write_all(download_head(options).as_bytes()).await?;
            let (mut rd, mut wr) = tokio::io::split(stream);
            let (upload_tx, mut upload_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
            runtime::spawn_scoped(async move {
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
async fn xhttp_serve_h2(
    stream: BoxStream,
    options: &XHttpOptions,
    handler: crate::stream::H2StreamHandler,
    scope: &str,
) -> Result<(), CoreError> {
    let mut builder = h2::server::Builder::new();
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

fn h2_respond_status(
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

fn h2_respond_download(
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

/// Pump an h2 request body into a sink closure.
async fn pump_body_h2<F, Fut>(mut recv_stream: h2::RecvStream, mut sink: F)
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = bool>,
{
    while let Some(Ok(data)) = recv_stream.data().await {
        let _ = recv_stream.flow_control().release_capacity(data.len());
        if !sink(data.to_vec()).await {
            return;
        }
    }
}

async fn xhttp_handle_h2_request(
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
                    if send_stream
                        .send_data(bytes::Bytes::copy_from_slice(&buf[..n]), false)
                        .is_err()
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
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge);
        let handler = handler.clone();
        runtime::spawn_scoped(async move {
            handler(Box::pin(app), None).await;
        });
        let Some(mut send_stream) = h2_respond_download(&mut respond, options) else {
            return;
        };
        let (upload_tx, mut upload_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        runtime::spawn_scoped(async move {
            while let Some(data) = upload_rx.recv().await {
                if bridge_wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = bridge_wr.shutdown().await;
        });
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
                        if send_stream
                            .send_data(bytes::Bytes::copy_from_slice(&buf[..n]), false)
                            .is_err()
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
    let send_stream = std::sync::Arc::new(std::sync::Mutex::new(send_stream));
    let padding_task = stream_up_padding(options, &headers).map(|(range, padding_len)| {
        let send_stream = send_stream.clone();
        runtime::spawn_scoped(async move {
            loop {
                let chunk = bytes::Bytes::from(vec![b'X'; padding_len]);
                if send_stream.lock().unwrap().send_data(chunk, false).is_err() {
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
        .unwrap()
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

type H3ServerSend = h3::server::RequestStream<h3_quinn::SendStream<bytes::Bytes>, bytes::Bytes>;
type H3ServerRecv = h3::server::RequestStream<h3_quinn::RecvStream, bytes::Bytes>;

async fn h3_respond_status(send: &mut H3ServerSend, status: http::StatusCode) {
    let response = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())
        .unwrap();
    let _ = send.send_response(response).await;
    let _ = send.finish().await;
}

async fn h3_respond_download(send: &mut H3ServerSend, options: &XHttpOptions) -> bool {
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
async fn pump_body_h3<F, Fut>(mut recv: H3ServerRecv, mut sink: F)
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

async fn xhttp_handle_h3_request(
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
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge);
        let handler = handler.clone();
        runtime::spawn_scoped(async move {
            handler(Box::pin(app), None).await;
        });
        if !h3_respond_download(&mut send, options).await {
            return;
        }
        let (upload_tx, mut upload_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        runtime::spawn_scoped(async move {
            while let Some(data) = upload_rx.recv().await {
                if bridge_wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = bridge_wr.shutdown().await;
        });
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
mod version_tests {
    use super::{
        apply_browser_headers, build_request, decide_http_version, effective_version,
        extract_session_seq, lookup_session, max_each_post_bytes, placed_uplink_data,
        register_session, remove_session, session_key, stream_up_padding, uplink_data_headers,
        validate_server_request,
        XHttpVersion,
    };
    use option::TlsOptions;

    fn tls(alpn: &[&str]) -> TlsOptions {
        TlsOptions {
            enabled: true,
            alpn: alpn.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn decide_matches_client_go() {
        // No TLS / disabled TLS -> HTTP/1.1.
        assert_eq!(decide_http_version(None).unwrap(), XHttpVersion::H1);
        let disabled = TlsOptions {
            alpn: vec!["h2".to_string()],
            ..Default::default()
        };
        assert_eq!(
            decide_http_version(Some(&disabled)).unwrap(),
            XHttpVersion::H1
        );
        // Empty ALPN and any other ALPN -> h2.
        assert_eq!(
            decide_http_version(Some(&tls(&[]))).unwrap(),
            XHttpVersion::H2
        );
        assert_eq!(
            decide_http_version(Some(&tls(&["h2"]))).unwrap(),
            XHttpVersion::H2
        );
        assert_eq!(
            decide_http_version(Some(&tls(&["h2", "http/1.1"]))).unwrap(),
            XHttpVersion::H2
        );
        assert_eq!(
            decide_http_version(Some(&tls(&["http/1.1", "h2"]))).unwrap(),
            XHttpVersion::H2
        );
        // Only http/1.1 -> HTTP/1.1; only h3 -> HTTP/3.
        assert_eq!(
            decide_http_version(Some(&tls(&["http/1.1"]))).unwrap(),
            XHttpVersion::H1
        );
        assert_eq!(
            decide_http_version(Some(&tls(&["h3"]))).unwrap(),
            XHttpVersion::H3
        );
        // REALITY -> h2 regardless of ALPN.
        let mut reality = tls(&["http/1.1"]);
        reality.reality = Some(option::RealityOptions {
            enabled: true,
            ..Default::default()
        });
        assert_eq!(
            decide_http_version(Some(&reality)).unwrap(),
            XHttpVersion::H2
        );
    }

    #[test]
    fn negotiated_alpn_wins_over_decided() {
        assert_eq!(
            effective_version(XHttpVersion::H2, Some("http/1.1")).unwrap(),
            XHttpVersion::H1
        );
        assert_eq!(
            effective_version(XHttpVersion::H1, Some("h2")).unwrap(),
            XHttpVersion::H2
        );
        assert_eq!(
            effective_version(XHttpVersion::H2, None).unwrap(),
            XHttpVersion::H2
        );
        assert!(effective_version(XHttpVersion::H2, Some("spdy/3")).is_err());
    }

    #[test]
    fn browser_header_sets() {
        let get = |headers: &[(String, String)], name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        // No UA -> chrome masquerade set (fetch variant).
        let mut headers = Vec::new();
        apply_browser_headers(&mut headers);
        assert!(get(&headers, "user-agent").unwrap().contains("Chrome/"));
        assert!(get(&headers, "sec-ch-ua")
            .unwrap()
            .contains("Google Chrome"));
        assert_eq!(get(&headers, "sec-fetch-mode").as_deref(), Some("cors"));
        assert_eq!(get(&headers, "priority").as_deref(), Some("u=1, i"));
        // Firefox name -> firefox set, no client hints.
        let mut headers = vec![("User-Agent".into(), "firefox".into())];
        apply_browser_headers(&mut headers);
        assert!(get(&headers, "user-agent").unwrap().contains("Firefox/"));
        assert!(get(&headers, "sec-ch-ua").is_none());
        assert_eq!(
            get(&headers, "accept-language").as_deref(),
            Some("en-US,en;q=0.5")
        );
        // Literal UA untouched.
        let mut headers = vec![("User-Agent".into(), "my-client/1.0".into())];
        apply_browser_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        // golang drops the UA header.
        let mut headers = vec![("User-Agent".into(), "golang".into())];
        apply_browser_headers(&mut headers);
        assert!(get(&headers, "user-agent").is_none());
    }

    #[test]
    fn uplink_data_default_key_and_chunking() {
        // F-X1: header placement default key is X-Data on
        // both sides (server used x_data and dropped the
        // payload); chunked key-N headers / key_N cookies
        // reassemble (splithttp config.go/hub.go defaults:
        // header chunks 3000-4000, cookie 2048-3072).
        let payload: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
        for placement in ["header", "cookie"] {
            let options = option::XHttpOptions {
                mode: "packet-up".into(),
                uplink_data_placement: placement.into(),
                ..Default::default()
            };
            let headers = uplink_data_headers(&options, &payload);
            if placement == "header" {
                assert!(headers.len() > 1, "payload must chunk: {headers:?}");
                assert!(headers.iter().all(|(k, v)| k.starts_with("X-Data-")
                    && (3000..=4000).contains(&v.len())
                    || v.len() < 3000));
            } else {
                assert_eq!(headers.len(), 1);
                assert!(headers[0].1.contains("x_data_0="));
                assert!(headers[0].1.contains("x_data_1="));
            }
            let got = placed_uplink_data(&options, &headers).unwrap().unwrap();
            assert_eq!(got, payload, "{placement}");
        }
        // Legacy single-key header still accepted; invalid
        // base64 errors instead of delivering an empty packet.
        let options = option::XHttpOptions {
            mode: "packet-up".into(),
            uplink_data_placement: "header".into(),
            ..Default::default()
        };
        let single = vec![(
            "x-data".to_string(),
            crate::stream::base64_url_encode(b"hi"),
        )];
        assert_eq!(
            placed_uplink_data(&options, &single).unwrap().unwrap(),
            b"hi"
        );
        let bad = vec![("X-Data-0".to_string(), "!!!".to_string())];
        assert!(placed_uplink_data(&options, &bad).is_err());
    }

    #[tokio::test]
    async fn session_registry_isolation_duplicate_and_ttl() {
        // F-X2: same base+session on two inbound scopes are
        // independent; duplicate download GET on a live
        // session is rejected instead of overwriting; idle
        // entries past the TTL are reaped.
        let options = option::XHttpOptions::default();
        let handler: crate::stream::H2StreamHandler =
            std::sync::Arc::new(|_stream, _source| Box::pin(async {}));
        let key_a = session_key("in-a", "/xh", "sess-x2");
        let key_b = session_key("in-b", "/xh", "sess-x2");
        assert!(register_session(&key_a, &options, &handler).is_some());
        assert!(register_session(&key_b, &options, &handler).is_some());
        assert!(register_session(&key_a, &options, &handler).is_none());
        let session = lookup_session(&key_a).unwrap();
        *session.last_activity.lock().unwrap() =
            std::time::Instant::now() - super::SESSION_IDLE_TTL - std::time::Duration::from_secs(1);
        assert!(lookup_session(&key_a).is_none(), "expired entry reaped");
        assert!(register_session(&key_a, &options, &handler).is_some());
        remove_session(&key_a);
        remove_session(&key_b);
    }

    #[test]
    fn extract_mixed_placement_path_index() {
        // F-X4: session in query, seq in path -> seq is the
        // first path segment.
        let options = option::XHttpOptions {
            session_placement: "query".into(),
            seq_placement: "path".into(),
            ..Default::default()
        };
        let (session, seq) =
            extract_session_seq(&options, "/xh", "/xh/7", "x_session=abc", &[]).unwrap();
        assert_eq!(session.as_deref(), Some("abc"));
        assert_eq!(seq, Some(7));
        // Both in path keeps session/seq order.
        let options = option::XHttpOptions::default();
        let (session, seq) = extract_session_seq(&options, "/xh", "/xh/abc/7", "", &[]).unwrap();
        assert_eq!(session.as_deref(), Some("abc"));
        assert_eq!(seq, Some(7));
    }

    #[test]
    fn packet_post_cap_default_and_configured() {
        // F-X3: hub.go cap is scMaxEachPostBytes.To with a
        // 1_000_000 default.
        let options = option::XHttpOptions::default();
        assert_eq!(max_each_post_bytes(&options), 1_000_000);
        let options = option::XHttpOptions {
            sc_max_each_post_bytes: (100, 200),
            ..Default::default()
        };
        assert_eq!(max_each_post_bytes(&options), 200);
    }

    #[test]
    fn request_crlf_injection_rejected_and_meta_encoded() {
        // F-X5: CRLF in configured header/host/path is an
        // error, never spliced into the h1 head; session ids
        // with reserved bytes are percent-encoded in path
        // and decoded back by the server extract.
        let mut options = option::XHttpOptions {
            path: "/xh".into(),
            headers: vec![("X-Test".into(), "ok\r\nInjected: 1".into())],
            ..Default::default()
        };
        assert!(build_request(&options, "GET", "example.com", Some("s"), None, None, &[]).is_err());
        options.headers.clear();
        assert!(build_request(
            &options,
            "GET",
            "exa\r\nmple.com",
            Some("s"),
            None,
            None,
            &[]
        )
        .is_err());
        options.path = "/xh\r\nInjected: 1".into();
        assert!(build_request(&options, "GET", "example.com", Some("s"), None, None, &[]).is_err());
        options.path = "/xh".into();
        let request = build_request(
            &options,
            "POST",
            "example.com",
            Some("a/b?c"),
            Some(3),
            None,
            &[],
        )
        .unwrap();
        assert!(request.path.contains("/xh/a%2Fb%3Fc/3"), "{}", request.path);
        let (session, seq) =
            extract_session_seq(&options, "/xh", "/xh/a%2Fb%3Fc/3", "", &[]).unwrap();
        assert_eq!(session.as_deref(), Some("a/b?c"));
        assert_eq!(seq, Some(3));
    }

    #[test]
    fn server_request_validation() {
        // F-X6: host 404, missing padding 400, mode gating
        // 400, CORS preflight 200 (hub.go ServeHTTP order).
        let options = option::XHttpOptions {
            host: vec!["example.com".into()],
            mode: "packet-up".into(),
            ..Default::default()
        };
        let padding = "X".repeat(200);
        let good_headers = vec![
            ("host".to_string(), "example.com:443".to_string()),
            (
                "referer".to_string(),
                format!("https://example.com/xh?x_padding={padding}"),
            ),
        ];
        let session = Some("s".to_string());
        assert_eq!(
            validate_server_request(&options, "GET", "", &good_headers, &session, &None),
            None
        );
        // Wrong host.
        let bad_host = vec![
            ("host".to_string(), "evil.com".to_string()),
            good_headers[1].clone(),
        ];
        assert_eq!(
            validate_server_request(&options, "GET", "", &bad_host, &session, &None),
            Some(404)
        );
        // Missing padding.
        assert_eq!(
            validate_server_request(&options, "GET", "", &good_headers[..1], &session, &None),
            Some(400)
        );
        // packet-up inbound, no-session POST (stream-one shape).
        assert_eq!(
            validate_server_request(&options, "POST", "", &good_headers, &None, &None),
            Some(400)
        );
        // packet-up inbound, stream-up shape (session, no seq).
        assert_eq!(
            validate_server_request(&options, "POST", "", &good_headers, &session, &None),
            Some(400)
        );
        // packet-up shape passes; GET with seq is uplink.
        assert_eq!(
            validate_server_request(&options, "GET", "", &good_headers, &session, &Some(0)),
            None
        );
        // CORS preflight bypasses padding/mode.
        let preflight = vec![
            ("host".to_string(), "example.com".to_string()),
            (
                "access-control-request-method".to_string(),
                "POST".to_string(),
            ),
        ];
        assert_eq!(
            validate_server_request(&options, "OPTIONS", "", &preflight, &None, &None),
            Some(200)
        );
    }

    #[test]
    fn stream_up_padding_gating() {
        let options = option::XHttpOptions::default();
        // No Referer marker and no obfs -> no padding.
        assert!(stream_up_padding(&options, &[]).is_none());
        let headers = vec![("referer".into(), "https://example.com/".into())];
        let (range, len) = stream_up_padding(&options, &headers).unwrap();
        assert_eq!(range, (20, 80));
        assert!((100..=1000).contains(&len));
        // Explicit range respected.
        let options = option::XHttpOptions {
            sc_stream_up_server_secs: (1, 1),
            x_padding_bytes: (10, 10),
            ..Default::default()
        };
        let (range, len) = stream_up_padding(&options, &headers).unwrap();
        assert_eq!(range, (1, 1));
        assert_eq!(len, 10);
    }
}
