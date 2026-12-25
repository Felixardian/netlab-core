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
//! server_max_header_bytes caps request heads.
//!
//! Backpressure (detail batch 1): every h2 send waits for
//! flow-control capacity (crate::h2_send_data) and receive
//! capacity is released only after the sink consumes, so a
//! slow peer/app throttles through the window instead of
//! queueing inside the h2 crate; the h2 server uses the
//! shared inbound builder (stream 4 MiB / connection 16 MiB
//! windows, 250 concurrent streams); session upload queueing
//! is byte-budgeted (1 MiB) rather than item-counted; the h3
//! client pins QUIC windows to the shared bounded defaults
//! (stream 6 MiB / connection 15 MiB) instead of quinn's
//! unbounded connection window. user_agent
//! browser names (and the no-UA default) expand to the full
//! masquerade header set (browser.go tryDefaultHeadersWith,
//! fetch variant) with date-extrapolated versions.

use common::{msg, BoxStream, CoreError};
use common::{TlsOptions, XHttpOptions};
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod request;
#[allow(unused_imports)]
use request::*;
#[allow(unused_imports)]
pub(crate) use request::{
    apply_browser_headers, browser_versions, build_request, days_from_civil, default_meta_key,
    greased_ch_ua, huffman_bits, padding_value, percent_decode, percent_encode, pick_host, place,
    rand_range, safari_version, session_id, uplink_data_headers, uplink_data_key, validate_request,
    BrowserVersions, Placement, XHttpRequest,
};
mod client;
#[allow(unused_imports)]
use client::*;
pub use client::{
    decide_http_version, default_alpn, effective_version, xhttp_dial, xhttp_h3_dial, xhttp_wrap,
    xhttp_wrap_h3, H3Client, XHttpDialed, XHttpVersion,
};
#[allow(unused_imports)]
pub(crate) use client::{
    download_accept, h2_send_request, h3_send_request, pump_download, pump_download_h2,
    pump_download_h3, read_response_head, spawn_drain_h2, spawn_drain_h3, spawn_upload_h2,
    spawn_upload_h3, upload_content_type, write_chunk, xhttp_wrap_inner, xmux_limits, H3RecvHalf,
    H3SendHalf, PooledConn, PooledTransport, XmuxLimits,
};
mod server;
#[allow(unused_imports)]
use server::*;
#[allow(unused_imports)]
pub(crate) use server::{
    cookie_get, deliver_packet, extract_padding, extract_session_seq, h2_respond_download,
    h2_respond_status, h3_respond_download, h3_respond_status, header_get, lookup_session,
    max_each_post_bytes, placed_uplink_data, pump_body, pump_body_h2, pump_body_h3, query_get,
    read_request_head, reap_expired_sessions, register_session, remove_session, server_base,
    session_key, stream_up_interval, stream_up_padding, validate_server_request,
    xhttp_handle_h2_request, xhttp_handle_h3_request, xhttp_serve_h1, xhttp_serve_h2,
    xhttp_sessions, H3ServerRecv, H3ServerSend, XHttpSession, SESSION_IDLE_TTL,
};
pub use server::{xhttp_serve, xhttp_serve_h3};

#[cfg(test)]
mod version_tests {
    use super::{
        apply_browser_headers, build_request, decide_http_version, effective_version,
        extract_session_seq, lookup_session, max_each_post_bytes, placed_uplink_data,
        register_session, remove_session, session_key, stream_up_padding, uplink_data_headers,
        validate_server_request, XHttpVersion,
    };
    use common::TlsOptions;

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
        reality.reality = Some(common::RealityOptions {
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
            let options = common::XHttpOptions {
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
        let options = common::XHttpOptions {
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
        let options = common::XHttpOptions::default();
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
        let options = common::XHttpOptions {
            session_placement: "query".into(),
            seq_placement: "path".into(),
            ..Default::default()
        };
        let (session, seq) =
            extract_session_seq(&options, "/xh", "/xh/7", "x_session=abc", &[]).unwrap();
        assert_eq!(session.as_deref(), Some("abc"));
        assert_eq!(seq, Some(7));
        // Both in path keeps session/seq order.
        let options = common::XHttpOptions::default();
        let (session, seq) = extract_session_seq(&options, "/xh", "/xh/abc/7", "", &[]).unwrap();
        assert_eq!(session.as_deref(), Some("abc"));
        assert_eq!(seq, Some(7));
    }

    #[test]
    fn packet_post_cap_default_and_configured() {
        // F-X3: hub.go cap is scMaxEachPostBytes.To with a
        // 1_000_000 default.
        let options = common::XHttpOptions::default();
        assert_eq!(max_each_post_bytes(&options), 1_000_000);
        let options = common::XHttpOptions {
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
        let mut options = common::XHttpOptions {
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
        let options = common::XHttpOptions {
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
        let options = common::XHttpOptions::default();
        // No Referer marker and no obfs -> no padding.
        assert!(stream_up_padding(&options, &[]).is_none());
        let headers = vec![("referer".into(), "https://example.com/".into())];
        let (range, len) = stream_up_padding(&options, &headers).unwrap();
        assert_eq!(range, (20, 80));
        assert!((100..=1000).contains(&len));
        // Explicit range respected.
        let options = common::XHttpOptions {
            sc_stream_up_server_secs: (1, 1),
            x_padding_bytes: (10, 10),
            ..Default::default()
        };
        let (range, len) = stream_up_padding(&options, &headers).unwrap();
        assert_eq!(range, (1, 1));
        assert_eq!(len, 10);
    }
}
