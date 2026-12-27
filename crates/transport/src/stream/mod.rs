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
//! grpc/http (TLS) and quic dials pool one multiplexing
//! session per pool key with single-flight establishment
//! (`pool::SessionPool`, driven by the engine dial path like
//! official per-outbound pooling); http without TLS is
//! HTTP/1.1 and stays one connection per dial, as upstream.
//! Deviations (explicit): grpc keepalive ping is approximated
//! with h2 PING frames.
//! WebSocket ping frames are answered with pong (RFC 6455
//! §5.5.2, as gorilla/websocket does for official/meow-rs/
//! clash-rs clients) and inbound frame length is capped.

use common::{
    msg, record_ws_ignored_frame_dropped, record_ws_malformed_frame, record_ws_oversized_frame,
    record_ws_pong_dropped, record_ws_relay_cancelled, BoxStream, CoreError, FrameBudget,
    PendingBuffer, TlsOptions, Transport,
};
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

mod ws;
#[allow(unused_imports)]
use ws::*;
#[allow(unused_imports)]
pub(crate) use ws::{
    encode_ws_frame_into, parse_ws_header, write_ws_frame, ws_bridge, ws_handshake, ws_pump,
    ws_wrap_inner, EarlyHandshake, EarlyWsStream, WsFrameHead, WsParseError, MAX_WS_FRAME,
    WS_FRAME_BUDGET,
};
pub use ws::{ws_accept_key, ws_server_bridge, ws_wrap};
mod httpupgrade;
pub use httpupgrade::httpupgrade_wrap;
#[allow(unused_imports)]
pub(crate) use httpupgrade::httpupgrade_wrap_inner;
#[allow(unused_imports)]
use httpupgrade::*;
mod grpc_http;
#[allow(unused_imports)]
use grpc_http::*;
pub use grpc_http::{
    grpc_frame, grpc_serve, grpc_unframe, grpc_wrap, http_serve, http_target, http_wrap,
    open_grpc_stream, open_http_h2_stream, sanitize_h2_headers, H2StreamHandler,
};
#[allow(unused_imports)]
pub(crate) use grpc_http::{
    grpc_path, grpc_wrap_inner, h2_bridge, h2_bridge_grpc, h2_bridge_trailers, h2_client,
    h2_client_with_timeout, http_wrap_inner, spawn_h2_server_keepalive, MAX_GRPC_MESSAGE,
};
mod quic;
pub use quic::{open_quic_stream, quic_dial_connection, quic_transport_dial};
pub mod pool;
pub use pool::{OpenError, SessionPool, V2rayPool, V2raySession};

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
    let tls_owned = prepare_transport_tls(tls, transport);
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
        let host = transport_authority(tls, server);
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

/// TLS options with the transport's default ALPN filled in
/// when the user configured none (official NewClient
/// SetNextProtos calls). Returns an owned clone only when a
/// default was applied.
pub fn prepare_transport_tls(
    tls: Option<&TlsOptions>,
    transport: Option<&Transport>,
) -> Option<TlsOptions> {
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
                return Some(cloned);
            }
        }
    }
    None
}

/// :authority / Host for a transport dial (official
/// b4ea548 + 9ec0aff WebSocket Host fallback): the TLS
/// server name when TLS is enabled and one is configured,
/// else the server address; IPv6 literals bracketed
/// (badhttp.FormatHost). A disabled TLS block's
/// server_name must not leak into the Host header, and
/// grpc authority carries no port.
pub fn transport_authority(tls: Option<&TlsOptions>, server: &str) -> String {
    let host = tls
        .filter(|t| t.enabled)
        .and_then(|t| t.server_name.as_deref())
        .filter(|name| !name.is_empty())
        .unwrap_or(server);
    common::format_host(host)
}

/// Whether this transport dial multiplexes over a pooled h2
/// session: grpc always (h2c included, grpc-go pools the
/// ClientConn either way), http only with TLS (plaintext is
/// HTTP/1.1, one connection per dial upstream too).
pub fn poolable_h2(transport: Option<&Transport>, tls: Option<&TlsOptions>) -> bool {
    match transport {
        Some(Transport::Grpc { .. }) => true,
        Some(Transport::Http { .. }) => tls.is_some_and(|t| t.enabled),
        _ => false,
    }
}

/// Establish one pooled h2 session over an already-dialed
/// underlay stream: TLS wrap (default ALPN + negotiated-ALPN
/// check, C-TR-1) then the h2 client handshake with the
/// transport's keepalive parameters. The engine pools the
/// returned `SendRequest` and opens one stream per dial via
/// `open_grpc_stream` / `open_http_h2_stream`.
pub async fn dial_h2_session(
    mut stream: BoxStream,
    tls: Option<&TlsOptions>,
    transport: &Transport,
    server: &str,
) -> Result<h2::client::SendRequest<bytes::Bytes>, CoreError> {
    let tls_owned = prepare_transport_tls(tls, Some(transport));
    let tls = tls_owned.as_ref().or(tls);
    let mut negotiated_alpn: Option<String> = None;
    if let Some(tls) = tls.filter(|t| t.enabled) {
        let (wrapped, alpn) = tls_wrap_alpn(stream, tls, server).await?;
        stream = wrapped;
        negotiated_alpn = alpn;
    }
    check_transport_alpn(transport, negotiated_alpn.as_deref())?;
    let (idle_timeout, ping_timeout) = match transport {
        Transport::Grpc {
            idle_timeout,
            ping_timeout,
            ..
        }
        | Transport::Http {
            idle_timeout,
            ping_timeout,
            ..
        } => (idle_timeout.as_str(), ping_timeout.as_str()),
        _ => return Err(msg("dial_h2_session: not an h2 transport")),
    };
    h2_client(stream, idle_timeout, ping_timeout).await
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
    fn transport_authority_sni_fallback_and_ipv6() {
        // Official 9ec0aff/b4ea548: Host/:authority falls
        // back to the TLS server name only when TLS is
        // enabled; IPv6 literals are bracketed.
        let mut tls = common::TlsOptions {
            enabled: true,
            server_name: Some("cdn.example.com".into()),
            ..Default::default()
        };
        assert_eq!(
            super::transport_authority(Some(&tls), "203.0.113.1"),
            "cdn.example.com"
        );
        tls.enabled = false;
        assert_eq!(
            super::transport_authority(Some(&tls), "203.0.113.1"),
            "203.0.113.1"
        );
        tls.enabled = true;
        tls.server_name = Some("2001:db8::1".into());
        assert_eq!(
            super::transport_authority(Some(&tls), "203.0.113.1"),
            "[2001:db8::1]"
        );
        assert_eq!(
            super::transport_authority(None, "2001:db8::2"),
            "[2001:db8::2]"
        );
        assert_eq!(
            common::format_host_port("example.com", 443, 443),
            "example.com"
        );
        assert_eq!(
            common::format_host_port("example.com", 8443, 443),
            "example.com:8443"
        );
        assert_eq!(
            common::format_host_port("2001:db8::1", 8443, 443),
            "[2001:db8::1]:8443"
        );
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

    #[test]
    fn grpc_unframe_consumes_only_a_complete_frame_even_on_parse_error() {
        let mut pending = grpc_frame(b"first").to_vec();
        let last = pending.pop().unwrap();
        let partial = pending.clone();
        assert_eq!(grpc_unframe(&mut pending).unwrap(), None);
        assert_eq!(pending, partial);

        pending.push(last);
        // A complete message with a truncated length-delimited field.
        let malformed = [0, 0, 0, 0, 3, 0x0a, 2, 1];
        pending.extend_from_slice(&malformed);
        let next = grpc_frame(b"next");
        pending.extend_from_slice(&next);
        assert_eq!(grpc_unframe(&mut pending).unwrap(), Some(b"first".to_vec()));
        assert_eq!(&pending[..malformed.len()], &malformed);
        assert!(grpc_unframe(&mut pending).is_err());
        assert_eq!(pending.as_slice(), &next[..]);
        assert_eq!(grpc_unframe(&mut pending).unwrap(), Some(b"next".to_vec()));
        assert!(pending.is_empty());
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
    use common::Transport;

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
