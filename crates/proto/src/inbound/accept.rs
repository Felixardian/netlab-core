//! Inbound accept layer: TLS/REALITY and transport (ws/httpupgrade/
//! http) acceptance (official: `common/listener`, `transport/*`
//! server sides; split from `server.rs`, layout batch 3, pure move).

use super::relay::prefixed;
use common::msg;
use common::BoxStream;
use common::CoreError;
use std::net::SocketAddr;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
// ---- TLS / v2ray transport accept ----

// Wrap an accepted stream in inbound TLS when configured
// (protocol/*/inbound.go: listener -> tls -> transport).

/// REALITY inbound accept when tls.reality.enabled: dial the
/// handshake destination with its DialerOptions (detour /
/// domain_resolver error at option parse) and mirror via
/// tls::tls13::reality_accept.
async fn accept_reality(
    stream: BoxStream,
    tls: &common::InboundTlsOptions,
) -> Result<BoxStream, CoreError> {
    // Official reality_server.go: handshake_timeout defaults
    // to C.TCPTimeout (15s) and ServerHandshake bounds the
    // whole REALITY handshake (dest dial included) with it;
    // a silent peer must not wait forever (C-TLS-1).
    let timeout = common::resolve_tls_handshake_timeout(tls.handshake_timeout.as_deref())
        .unwrap_or(common::TLS_HANDSHAKE_TIMEOUT_DEFAULT);
    tokio::time::timeout(timeout, accept_reality_inner(stream, tls))
        .await
        .map_err(|_| msg("tls: handshake timeout"))?
}

async fn accept_reality_inner(
    stream: BoxStream,
    tls: &common::InboundTlsOptions,
) -> Result<BoxStream, CoreError> {
    // REALITY is a TLS 1.3 handshake and TLS 1.0/1.1 support
    // was removed; an explicit below-1.2 bound errors instead
    // of being ignored.
    if tls::tls::below_tls12_requested(&tls.min_version, &tls.max_version) {
        return Err(tls::tls::unsupported_tls_version_error(
            &tls.min_version,
            &tls.max_version,
        ));
    }
    // C-TLS-2 defense for programmatic construction that
    // bypassed option parse (incl. engine-injected provider
    // keys): mutually exclusive fields error before any byte
    // is read, never silently ignored.
    let conflicts = tls.reality_conflicts();
    if !conflicts.is_empty() {
        return Err(msg(format!("tls: {}", conflicts.join("; "))));
    }
    let reality = tls.reality.as_ref().unwrap();
    // REALITY server is TLS-1.3-only: inbound min/max bounds
    // are pre-checked before dialing the handshake dest
    // (previously they were ignored on this entry).
    tls::tls_dispatch::resolve_reality_server_versions(&tls.min_version, &tls.max_version)?;
    let private_key = tls::tls::base64_decode_url(reality.private_key.trim())
        .filter(|k| k.len() == 32)
        .ok_or_else(|| msg("reality: invalid private_key"))?;
    let mut short_ids: Vec<[u8; 8]> = Vec::new();
    if reality.short_id.is_empty() {
        short_ids.push([0u8; 8]);
    }
    for value in &reality.short_id {
        let decoded = tls::tls13::decode_hex(value)
            .filter(|d| d.len() <= 8)
            .ok_or_else(|| msg(format!("reality: decode short_id: {value}")))?;
        let mut short_id = [0u8; 8];
        short_id[..decoded.len()].copy_from_slice(&decoded);
        short_ids.push(short_id);
    }
    let port = if reality.handshake_server_port == 0 {
        443
    } else {
        reality.handshake_server_port
    };
    let dest_addr = tokio::net::lookup_host((reality.handshake_server.as_str(), port))
        .await
        .map_err(|e| msg(format!("reality: resolve handshake server: {e}")))?
        .next()
        .ok_or_else(|| msg("reality: handshake server did not resolve"))?;
    let dest = net::with_dialer_options(
        reality.handshake_dialer.clone(),
        net::connect_tcp(dest_addr),
    )
    .await
    .map_err(|e| msg(format!("reality: failed to dial dest: {e}")))?;
    let config = tls::tls13::RealityServerConfig {
        server_name: tls.server_name.clone().unwrap_or_default(),
        alpn: tls.alpn.clone(),
        private_key: private_key.as_slice().try_into().unwrap(),
        short_ids,
        max_time_difference: reality
            .max_time_difference
            .as_deref()
            .and_then(common::parse_duration),
    };
    tls::tls13::reality_accept(stream, &config, Box::pin(dest)).await
}

fn reality_enabled(tls: Option<&common::InboundTlsOptions>) -> bool {
    tls.as_ref()
        .is_some_and(|t| t.enabled && t.reality.as_ref().is_some_and(|r| r.enabled))
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_tls(
    stream: BoxStream,
    tls: Option<&common::InboundTlsOptions>,
    default_alpn: &[&str],
    what: &str,
) -> Result<BoxStream, CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    Ok(common::preserve_raw_fd(
        accept_tls_inner(stream, tls, default_alpn, what).await?,
        underlay_fd,
    ))
}

async fn accept_tls_inner(
    stream: BoxStream,
    tls: Option<&common::InboundTlsOptions>,
    default_alpn: &[&str],
    what: &str,
) -> Result<BoxStream, CoreError> {
    if reality_enabled(tls) {
        return accept_reality(stream, tls.as_ref().unwrap()).await;
    }
    match tls {
        Some(tls) if tls.enabled => {
            // Unset/explicit-zero -> official 15s default,
            // never unbounded (C-TLS-1). The value was
            // validated at option parse; a malformed one
            // (programmatic construction) falls back to the
            // default rather than disabling the bound.
            let timeout = Some(
                common::resolve_tls_handshake_timeout(tls.handshake_timeout.as_deref())
                    .unwrap_or(common::TLS_HANDSHAKE_TIMEOUT_DEFAULT),
            );
            // tls_accept_options also handles server ECH
            // (tls.ech.enabled, tls::ech_server).
            let (stream, _alpn) =
                tls::ech_server::tls_accept_options(stream, tls, default_alpn, timeout).await?;
            Ok(stream)
        }
        _ => Err(msg(format!(
            "{what}: tls.enabled is required (official inbound requires TLS)"
        ))),
    }
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_tls_alpn(
    stream: BoxStream,
    tls: Option<&common::InboundTlsOptions>,
    default_alpn: &[&str],
    what: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = accept_tls_alpn_inner(stream, tls, default_alpn, what).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn accept_tls_alpn_inner(
    stream: BoxStream,
    tls: Option<&common::InboundTlsOptions>,
    default_alpn: &[&str],
    what: &str,
) -> Result<(BoxStream, Option<String>), CoreError> {
    if reality_enabled(tls) {
        let alpn = tls.as_ref().unwrap().alpn.first().cloned();
        return Ok((accept_reality(stream, tls.as_ref().unwrap()).await?, alpn));
    }
    match tls {
        Some(tls) if tls.enabled => {
            // Unset/explicit-zero -> official 15s default,
            // never unbounded (C-TLS-1). The value was
            // validated at option parse; a malformed one
            // (programmatic construction) falls back to the
            // default rather than disabling the bound.
            let timeout = Some(
                common::resolve_tls_handshake_timeout(tls.handshake_timeout.as_deref())
                    .unwrap_or(common::TLS_HANDSHAKE_TIMEOUT_DEFAULT),
            );
            tls::ech_server::tls_accept_options(stream, tls, default_alpn, timeout).await
        }
        _ => Err(msg(format!(
            "{what}: tls.enabled is required (official inbound requires TLS)"
        ))),
    }
}

/// Optional TLS (vless/vmess/http/mixed may run plaintext).
pub async fn accept_tls_optional(
    stream: BoxStream,
    tls: Option<&common::InboundTlsOptions>,
    default_alpn: &[&str],
) -> Result<BoxStream, CoreError> {
    Ok(accept_tls_optional_alpn(stream, tls, default_alpn).await?.0)
}

/// Like `accept_tls_optional`, also returning the negotiated
/// ALPN (xhttp h1/h2 dispatch). None for plaintext and for
/// REALITY (the hand-written server handshake does not surface
/// its selection; xhttp then sniffs the h2 client preface,
/// which is unambiguous on the decrypted stream).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_tls_optional_alpn(
    stream: BoxStream,
    tls: Option<&common::InboundTlsOptions>,
    default_alpn: &[&str],
) -> Result<(BoxStream, Option<String>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, rest) = accept_tls_optional_alpn_inner(stream, tls, default_alpn).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), rest))
}

async fn accept_tls_optional_alpn_inner(
    stream: BoxStream,
    tls: Option<&common::InboundTlsOptions>,
    default_alpn: &[&str],
) -> Result<(BoxStream, Option<String>), CoreError> {
    if reality_enabled(tls) {
        return Ok((accept_reality(stream, tls.as_ref().unwrap()).await?, None));
    }
    match tls {
        Some(tls) if tls.enabled => {
            // Unset/explicit-zero -> official 15s default,
            // never unbounded (C-TLS-1). The value was
            // validated at option parse; a malformed one
            // (programmatic construction) falls back to the
            // default rather than disabling the bound.
            let timeout = Some(
                common::resolve_tls_handshake_timeout(tls.handshake_timeout.as_deref())
                    .unwrap_or(common::TLS_HANDSHAKE_TIMEOUT_DEFAULT),
            );
            tls::ech_server::tls_accept_options(stream, tls, default_alpn, timeout).await
        }
        _ => Ok((stream, None)),
    }
}

async fn read_http_head(stream: &mut BoxStream) -> Result<(String, Vec<u8>), CoreError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("http head: unexpected EOF"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
            return Ok((head, buf[pos + 4..].to_vec()));
        }
        // F-TR5: official http.DefaultMaxHeaderBytes (1MiB).
        if buf.len() > 1024 * 1024 {
            return Err(msg("http head too large"));
        }
    }
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// WebSocket server accept (transport/v2raywebsocket server):
/// 101 upgrade, binary frames. Early data (official
/// ServeHTTP): empty `early_data_header_name` reads base64url
/// appended to the request URI after the configured path;
/// a named header carries it instead. The server does not
/// cap decoded length (max_early_data only gates the path
/// check client-side, F-TR4a); undecodable early data is a
/// 400, never silently dropped. A plain
/// Sec-WebSocket-Protocol subprotocol is not early data.
/// Configured headers ride the 101 response: official sets
/// upgrader.Header but UpgradeHTTP does not use that
/// upgrader, so ours is a registered superset (F-TR4).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
/// common/badhttp.ForwardedSource, with the optional trusted proxy policy.
pub(crate) fn forwarded_source_from_head(
    head: &str,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
) -> Option<SocketAddr> {
    let values: Vec<&str> = head
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("x-forwarded-for")
                .then(|| value.trim())
        })
        .collect();
    xff.client_source(peer, &values)
}

pub(crate) fn forwarded_http_source(
    headers: &http::HeaderMap,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
) -> SocketAddr {
    let values = common::XForwardedForOptions::http_values(headers);
    xff.request_source(peer, &values)
}

pub async fn accept_websocket(
    stream: BoxStream,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
    expected_path: Option<&str>,
    headers: &[(String, String)],
    max_early_data: u32,
    early_data_header_name: &str,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, source) = accept_websocket_inner(
        stream,
        peer,
        xff,
        expected_path,
        headers,
        max_early_data,
        early_data_header_name,
    )
    .await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), source))
}

/// Strict base64 RawURLEncoding (Go
/// base64.RawURLEncoding.DecodeString): no padding, URL
/// alphabet only (F-TR4c).
pub(crate) fn base64_decode_raw_url(input: &str) -> Option<Vec<u8>> {
    if input.len() % 4 == 1
        || !input
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    tls::tls::base64_decode_url(input)
}

pub(crate) fn percent_decode_path(value: &str) -> String {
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

async fn accept_websocket_inner(
    mut stream: BoxStream,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
    expected_path: Option<&str>,
    headers: &[(String, String)],
    max_early_data: u32,
    early_data_header_name: &str,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    // Official http.Server ReadHeaderTimeout = C.TCPTimeout.
    let (head, leftover) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        read_http_head(&mut stream),
    )
    .await
    .map_err(|_| msg("websocket: handshake timeout"))??;
    let request_line = head.lines().next().unwrap_or_default();
    let uri = request_line.split_whitespace().nth(1).unwrap_or("/");
    let expected = expected_path.map(|expected| {
        if expected.starts_with('/') {
            expected.to_string()
        } else {
            format!("/{expected}")
        }
    });
    // Resolve early data before upgrading (official order:
    // bad path 404, bad early data 400, then upgrade).
    // Official compares the percent-decoded URL.Path
    // (query excluded, F-TR4b/c) and decodes the raw
    // RequestURI suffix after the configured path.
    let decoded_path = percent_decode_path(uri.split('?').next().unwrap_or(uri));
    let mut early: Vec<u8> = Vec::new();
    if early_data_header_name.is_empty() {
        if let Some(expected) = &expected {
            if max_early_data == 0 && decoded_path != *expected {
                stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Err(msg(format!("websocket: unexpected path {uri}")));
            }
            match uri.strip_prefix(expected.as_str()) {
                Some(rest) => {
                    if !rest.is_empty() {
                        early = base64_decode_raw_url(rest)
                            .ok_or_else(|| msg("websocket: decode early data failed"))?;
                    }
                }
                None => {
                    stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await?;
                    return Err(msg(format!("websocket: unexpected path {uri}")));
                }
            }
        }
    } else {
        if let Some(expected) = &expected {
            if decoded_path != *expected {
                stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Err(msg(format!("websocket: unexpected path {uri}")));
            }
        }
        if let Some(value) = header_value(&head, early_data_header_name) {
            if !value.is_empty() {
                early = base64_decode_raw_url(value)
                    .ok_or_else(|| msg("websocket: decode early data failed"))?;
            }
        }
    }
    // F-TR3: ws.UpgradeHTTP validates method/Connection/
    // Upgrade/Sec-WebSocket-Version/Key; only path and key
    // presence were checked.
    let method = request_line.split_whitespace().next().unwrap_or_default();
    let header_has_token = |name: &str, token: &str| {
        header_value(&head, name).is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    };
    let key = header_value(&head, "sec-websocket-key");
    let valid_handshake = method == "GET"
        && header_has_token("connection", "upgrade")
        && header_has_token("upgrade", "websocket")
        && header_value(&head, "sec-websocket-version") == Some("13")
        && key.is_some_and(|key| {
            tls::tls::base64_decode(key).is_some_and(|decoded| decoded.len() == 16)
        });
    if !valid_handshake {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg("websocket: invalid upgrade request"));
    }
    let key = key.unwrap();
    let accept = transport::stream::ws_accept_key(key);
    // Configured transport headers ride the 101 response
    // (official upgrader Header = options.Headers).
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    // Shared ws relay (transport): frame budget checked
    // from the header, retained buffers, ping answered with
    // pong, close echoed, and either direction's failure
    // cancels the other. Early data is delivered first.
    Ok((
        transport::stream::ws_server_bridge(prefixed(leftover, stream), early),
        forwarded_source_from_head(&head, peer, xff),
    ))
}

/// HTTPUpgrade server accept (transport/v2rayhttpupgrade).
/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_httpupgrade(
    stream: BoxStream,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
    expected_host: &str,
    expected_path: &str,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, source) =
        accept_httpupgrade_inner(stream, peer, xff, expected_host, expected_path).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), source))
}

async fn accept_httpupgrade_inner(
    mut stream: BoxStream,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
    expected_host: &str,
    expected_path: &str,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let (head, leftover) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        read_http_head(&mut stream),
    )
    .await
    .map_err(|_| msg("httpupgrade: handshake timeout"))??;
    let request_line = head.lines().next().unwrap_or_default();
    let path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let expected = if expected_path.is_empty() {
        "/".to_string()
    } else if expected_path.starts_with('/') {
        expected_path.to_string()
    } else {
        format!("/{expected_path}")
    };
    if path.split('?').next() != Some(expected.as_str()) {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg(format!("httpupgrade: unexpected path {path}")));
    }
    // Official ServeHTTP: configured host must match the
    // Host header (400), method must be GET, Connection /
    // Upgrade must equal upgrade/websocket, and a real
    // websocket request (Sec-WebSocket-Key present) is
    // rejected; all but host are 404. Configured headers
    // are stored but not emitted by official.
    let request_method = request_line.split_whitespace().next().unwrap_or_default();
    if !expected_host.is_empty() && header_value(&head, "host") != Some(expected_host) {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg("httpupgrade: bad host"));
    }
    let header_eq = |name: &str, value: &str| {
        header_value(&head, name).is_some_and(|v| v.eq_ignore_ascii_case(value))
    };
    if request_method != "GET"
        || !header_eq("connection", "upgrade")
        || !header_eq("upgrade", "websocket")
        || header_value(&head, "sec-websocket-key").is_some()
    {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg("httpupgrade: not an upgrade request"));
    }
    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await?;
    Ok((
        prefixed(leftover, stream),
        forwarded_source_from_head(&head, peer, xff),
    ))
}

/// HTTP/1.1 v2rayhttp server accept (transport/v2rayhttp
/// ServeHTTP hijack path): host exact (with port), path
/// prefix, empty method accepts any; 200 + Cache-Control:
/// no-store + configured headers, then raw stream. A
/// Content-Length request body already buffered is replayed
/// first (official reads it before hijacking).
pub async fn accept_http_h1(
    mut stream: BoxStream,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
    hosts: &[String],
    path: &str,
    method: &str,
    headers: &[(String, String)],
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let (head, leftover) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        read_http_head(&mut stream),
    )
    .await
    .map_err(|_| msg("v2ray-http: handshake timeout"))??;
    let request_line = head.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let request_method = parts.next().unwrap_or_default();
    let uri = parts.next().unwrap_or("/");
    let expected_path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let host_ok = hosts.is_empty()
        || header_value(&head, "host").is_some_and(|host| hosts.iter().any(|h| h == host));
    if !host_ok {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg("v2ray-http: bad host"));
    }
    if !uri
        .split('?')
        .next()
        .unwrap_or(uri)
        .starts_with(&expected_path)
        || (!method.is_empty() && request_method != method)
    {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Err(msg(format!("v2ray-http: bad path or method {uri}")));
    }
    let mut response = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n".to_string();
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    Ok((
        prefixed(leftover, stream),
        forwarded_source_from_head(&head, peer, xff),
    ))
}

/// fd-passthrough wrapper: the underlay TCP fd (multiplex
/// brutal setsockopt, official Upstream() walk) is captured
/// before wrapping and re-attached to the wrapped stream.
pub async fn accept_transport(
    stream: BoxStream,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
    transport: &Option<common::Transport>,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    let underlay_fd = common::box_stream_raw_fd(&stream);
    let (stream, source) = accept_transport_inner(stream, peer, xff, transport).await?;
    Ok((common::preserve_raw_fd(stream, underlay_fd), source))
}

async fn accept_transport_inner(
    stream: BoxStream,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
    transport: &Option<common::Transport>,
) -> Result<(BoxStream, Option<SocketAddr>), CoreError> {
    match transport {
        None => Ok((stream, None)),
        Some(common::Transport::WebSocket {
            path,
            headers,
            max_early_data,
            early_data_header_name,
        }) => {
            accept_websocket(
                stream,
                peer,
                xff,
                path.as_deref(),
                headers,
                *max_early_data,
                early_data_header_name,
            )
            .await
        }
        Some(common::Transport::HttpUpgrade { host, path, .. }) => {
            accept_httpupgrade(stream, peer, xff, host, path).await
        }
        Some(other) => Err(msg(format!(
            "inbound transport {} requires accept_transport_handler",
            other.type_name()
        ))),
    }
}

/// Like `accept_transport`, but h2 transports (grpc/http)
/// multiplex many proxy streams over one connection: each
/// accepted stream is handed to `handler`. Non-h2 transports
/// call `handler` once with the accepted stream.
pub async fn accept_transport_handler(
    stream: BoxStream,
    peer: SocketAddr,
    xff: &common::XForwardedForOptions,
    transport: &Option<common::Transport>,
    handler: transport::stream::H2StreamHandler,
    negotiated_alpn: Option<&str>,
    scope: &str,
) -> Result<(), CoreError> {
    match transport {
        Some(common::Transport::Grpc {
            service_name,
            idle_timeout,
            ping_timeout,
            permit_without_stream,
        }) => {
            transport::stream::grpc_serve(
                stream,
                peer,
                xff,
                service_name,
                idle_timeout,
                ping_timeout,
                *permit_without_stream,
                handler,
            )
            .await
        }
        Some(common::Transport::Http {
            host,
            path,
            method,
            headers,
            idle_timeout,
            ping_timeout,
        }) => {
            // Official http.Server serves h2 only when ALPN
            // negotiated it; otherwise HTTP/1.1 (plaintext or
            // http/1.1 ALPN) with the hijack semantics.
            if negotiated_alpn == Some("h2") {
                transport::stream::http_serve(
                    stream,
                    peer,
                    xff,
                    host,
                    path,
                    method,
                    headers,
                    idle_timeout,
                    ping_timeout,
                    handler,
                )
                .await
            } else {
                let (stream, source) =
                    accept_http_h1(stream, peer, xff, host, path, method, headers).await?;
                handler(stream, source).await;
                Ok(())
            }
        }
        Some(common::Transport::XHttp(options)) => {
            // Boxed: xhttp_serve's future is ~70KB; inlining it
            // inflates every dispatch_conn future (vless/vmess/
            // trojan arms) and overflows the stack in debug.
            Box::pin(transport::xhttp::xhttp_serve(
                stream,
                options,
                handler,
                negotiated_alpn,
                scope,
            ))
            .await
        }
        _ => {
            let (stream, source) = accept_transport(stream, peer, xff, transport).await?;
            handler(stream, source).await;
            Ok(())
        }
    }
}
