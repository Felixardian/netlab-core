use super::parse_url;

#[test]
fn userinfo_percent_decoded_and_idna_host() {
    // Go url.Parse decodes userinfo; Basic auth sends
    // "user:password" (empty password without a colon).
    let url = parse_url("https://user%40name:p%3Ass@example.com/path").unwrap();
    assert_eq!(url.userinfo.as_deref(), Some("user@name:p:ss"));
    let url = parse_url("https://onlyuser@example.com/").unwrap();
    assert_eq!(url.userinfo.as_deref(), Some("onlyuser:"));
    assert!(parse_url("https://bad%zz@example.com/").is_err());
    // helpers.go requestAuthority idna.Lookup.ToASCII.
    let url = parse_url("https://münchen.example/path").unwrap();
    assert_eq!(url.host, "xn--mnchen-3ya.example");
    let url = parse_url("https://EXAMPLE.com/").unwrap();
    assert_eq!(url.host, "EXAMPLE.com");
}

#[test]
fn apple_engine_validation_matches_official() {
    // common/httpclient/apple_transport_darwin.go
    // newAppleSessionConfig + common/tls/system_client.go
    // ValidateSystemTLSOptions error surface.
    let client = |json: &str| {
        let options = option::parse(&format!(
            r#"{{"http_clients":[{{"tag":"a","engine":"apple",{json}}}]}}"#
        ))
        .unwrap();
        options.http_clients[0].clone()
    };
    assert!(super::validate_apple_client(&client(r#""version":2"#)).is_ok());
    assert!(super::validate_apple_client(&client(r#""version":0"#)).is_ok());
    let err = |json: &str| {
        super::validate_apple_client(&client(json))
            .unwrap_err()
            .to_string()
    };
    assert_eq!(
        err(r#""version":1"#),
        "HTTP/1.1 is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""version":3"#),
        "HTTP/3 is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""disable_version_fallback":true"#),
        "disable_version_fallback is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""idle_timeout":"1m""#),
        "HTTP/2 options are unsupported in Apple HTTP engine"
    );
    // initial_packet_size is parse-gated to version 3 in
    // this kernel, so construct the client directly.
    let mut quic_client = client(r#""version":2"#);
    quic_client.quic.initial_packet_size = 1200;
    assert_eq!(
        super::validate_apple_client(&quic_client)
            .unwrap_err()
            .to_string(),
        "QUIC options are unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""tls":{"alpn":["h2"]}"#),
        "tls.alpn is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""tls":{"disable_sni":true}"#),
        "disable_sni is unsupported in Apple HTTP engine"
    );
    assert_eq!(
        err(r#""tls":{"cipher_suites":["TLS_AES_128_GCM_SHA256"]}"#),
        "cipher_suites is unsupported in Apple HTTP engine"
    );
    // Officially supported but not ported: explicit, never
    // silently ignored.
    assert!(
        err(r#""tls":{"certificate_public_key_sha256":["AAAA"]}"#).contains("not yet supported")
    );
    assert!(err(r#""tls":{"certificate_path":"ca.pem"}"#).contains("not yet supported"));
    assert!(super::validate_apple_client(&client(
        r#""tls":{"insecure":true,"min_version":"1.2","max_version":"1.3"}"#
    ))
    .is_ok());
    assert_eq!(super::tls_version_code("1.3"), Some(0x0304));
    assert_eq!(super::tls_version_code("2.0"), None);
}

#[test]
fn response_body_cap_enforced() {
    // 62: unified 32MiB cap (provider fetch cap parity).
    let mut body = vec![0u8; super::MAX_HTTP_RESPONSE_BODY];
    assert!(super::extend_body_capped(&mut body, b"x").is_err());
    assert_eq!(body.len(), super::MAX_HTTP_RESPONSE_BODY);
    // Decompression output cap: gzip bomb of zeros.
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(&vec![0u8; super::MAX_HTTP_RESPONSE_BODY + 1])
        .unwrap();
    let compressed = encoder.finish().unwrap();
    assert!(compressed.len() < super::MAX_HTTP_RESPONSE_BODY);
    let mut response = super::HttpResponse {
        status: 200,
        reason: String::new(),
        etag: String::new(),
        location: None,
        subscription: None,
        body: compressed,
        content_encoding: "gzip".to_string(),
        headers: Vec::new(),
    };
    let err = super::finish_response(&mut response, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("response body too large"), "{err}");
    // Chunked decoder refuses oversized chunk declarations.
    let header = format!("{:x}\r\n", super::MAX_HTTP_RESPONSE_BODY + 1);
    assert!(super::decode_chunked(header.as_bytes()).is_none());
}

#[test]
fn connection_rotation_epoch_retires_pools() {
    // managed_transport.go acquireEpoch: first rotating
    // request arms the deadline, requests before it keep
    // the epoch, the first at/after it retires pooled
    // connections and starts a fresh epoch.
    let shared = super::SharedHttpTransport::new();
    let start = std::time::Instant::now();
    let interval = std::time::Duration::from_secs(60);
    assert!(!shared.rotate_if_due(interval, start));
    assert!(!shared.rotate_if_due(interval, start + std::time::Duration::from_secs(59)));
    assert!(shared.rotate_if_due(interval, start + interval));
    assert!(!shared.rotate_if_due(
        interval,
        start + interval + std::time::Duration::from_secs(1)
    ));
    // Zero interval never rotates.
    let shared = super::SharedHttpTransport::new();
    assert!(!shared.rotate_if_due(std::time::Duration::ZERO, start));
    assert!(shared.state.lock().unwrap().epoch_deadline.is_none());
}

#[test]
fn h3_pool_key_consistency_and_broken_eviction() {
    // B-H1: sessions are pooled under http_pool_key
    // ("{authority}|{leaf}"), so the cached fast path must
    // look up that key (not the bare authority, which never
    // hits) and broken-marking must evict those keys (the
    // bare-authority remove was a no-op).
    let authority = "https://example.com:443";
    let key = super::http_pool_key_for(authority, "leaf-a");
    assert_eq!(key, "https://example.com:443|leaf-a");
    let mut pool: std::collections::HashMap<String, ()> = [
        (key.clone(), ()),
        (super::http_pool_key_for(authority, "leaf-b"), ()),
        (
            super::http_pool_key_for("https://example.com.evil:443", "leaf-a"),
            (),
        ),
        (
            super::http_pool_key_for("https://other.example:443", "leaf-a"),
            (),
        ),
    ]
    .into_iter()
    .collect();
    // Fast-path lookup by pool key hits; by authority misses.
    assert!(pool.contains_key(&key));
    assert!(!pool.contains_key(authority));
    super::evict_h3_authority(&mut pool, authority);
    assert_eq!(pool.len(), 2, "both leaf variants evicted: {pool:?}");
    assert!(pool.contains_key("https://example.com.evil:443|leaf-a"));
    assert!(pool.contains_key("https://other.example:443|leaf-a"));
}

#[test]
fn h3_stream_window_does_not_write_connection_window() {
    // B-H2: official NewQUICConfig maps the two windows
    // independently; stream-only config must leave the
    // connection window at the quinn default.
    let client = |json: &str| {
        let options = option::parse(&format!(
            r#"{{"http_clients":[{{"tag":"a","version":3,{json}}}]}}"#
        ))
        .unwrap();
        options.http_clients[0].clone()
    };
    let (stream, connection) =
        super::h3_receive_windows(&client(r#""stream_receive_window":1048576"#));
    assert_eq!(stream.map(|w| w.into_inner()), Some(1048576));
    assert_eq!(connection, None);
    let (stream, connection) = super::h3_receive_windows(&client(
        r#""stream_receive_window":1048576,"connection_receive_window":4194304"#,
    ));
    assert_eq!(stream.map(|w| w.into_inner()), Some(1048576));
    assert_eq!(connection.map(|w| w.into_inner()), Some(4194304));
    let (stream, connection) = super::h3_receive_windows(&client(r#""version":3"#));
    assert_eq!((stream, connection), (None, None));
}

#[tokio::test]
async fn close_idle_retires_busy_h2_and_clears_fallback_memory() {
    // B-H4: CloseIdleConnections/Reset must not abort an
    // in-flight h2 exchange, and the fresh epoch drops
    // h2-fallback / h3-broken memory (rebuild(nil)).
    async fn h2_session(active: usize) -> super::H2Session {
        let (client_io, server_io) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            if let Ok(mut conn) = h2::server::handshake(server_io).await {
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let _ = respond.send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        true,
                    );
                }
            }
        });
        let (send, connection) = h2::client::handshake(client_io).await.unwrap();
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        super::H2Session {
            send,
            task: task.abort_handle(),
            active: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(active)),
        }
    }
    let shared = super::SharedHttpTransport::new();
    let busy = h2_session(1).await;
    let idle = h2_session(0).await;
    {
        let mut state = shared.state.lock().unwrap();
        state.pools[0].h2.insert("busy|".into(), busy);
        state.pools[0].h2.insert("idle|".into(), idle);
        state.h2_fallback.insert("https://example.com:443".into());
        state.h3_broken.insert(
            "https://example.com:443".into(),
            (
                std::time::Instant::now() + std::time::Duration::from_secs(60),
                std::time::Duration::from_secs(60),
            ),
        );
    }
    shared.close_idle();
    let state = shared.state.lock().unwrap();
    assert!(state.pools[0].h2.is_empty(), "pool drained");
    assert_eq!(
        state.retired_h2.len(),
        1,
        "busy session retired, idle dropped"
    );
    assert!(
        !state.retired_h2[0].task.is_finished(),
        "in-flight h2 task must not be aborted"
    );
    assert!(state.h2_fallback.is_empty(), "fallback memory cleared");
    assert!(state.h3_broken.is_empty(), "h3 broken memory cleared");
}

#[test]
fn reset_network_covers_inline_transports() {
    // B-H4: inline transports are tracked by the manager
    // (trackTransport) so ResetNetwork resets them too.
    let state = super::HttpClientState::<()>::new();
    let inline = std::sync::Arc::new(super::SharedHttpTransport::new());
    inline
        .state
        .lock()
        .unwrap()
        .h2_fallback
        .insert("https://example.com:443".into());
    super::track_transport(&state, &inline);
    super::close_idle_transports(&state);
    assert!(inline.state.lock().unwrap().h2_fallback.is_empty());
}

#[tokio::test]
async fn websocket_upgrade_from_request_headers_and_101_not_pooled() {
    // B-H6: requestRequiresHTTP1 sees request-level
    // headers (merged with client headers), and a 101
    // response connection is never reusable.
    let options = option::parse(r#"{"http_clients":[{"tag":"a","version":2}]}"#).unwrap();
    let client = options.http_clients[0].clone();
    let mut spec = super::RequestSpec {
        method: "GET".into(),
        url: super::parse_url("https://example.com/ws").unwrap(),
        headers: Vec::new(),
        body: None,
    };
    spec.set_header("Connection", "Upgrade".into());
    spec.set_header("Upgrade", "websocket".into());
    let (effective, _, _) = super::effective_headers(&client, &spec).unwrap();
    assert!(super::request_requires_http1(&effective));
    // Client header replacing Upgrade removes the upgrade.
    let options =
        option::parse(r#"{"http_clients":[{"tag":"a","version":2,"headers":{"Upgrade":"h2c"}}]}"#)
            .unwrap();
    let (effective, _, _) = super::effective_headers(&options.http_clients[0], &spec).unwrap();
    assert!(!super::request_requires_http1(&effective));

    use tokio::io::AsyncWriteExt as _;
    let (mut peer, io) = tokio::io::duplex(65536);
    peer.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    .await
    .unwrap();
    let mut stream: super::BoxStream = Box::pin(io);
    let mut buf = Vec::new();
    let (response, reusable) = super::read_http1_response(&mut stream, &mut buf, "GET")
        .await
        .unwrap();
    assert_eq!(response.status, 101);
    assert!(!reusable, "101 connection must not return to the pool");
}
