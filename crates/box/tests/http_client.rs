//! http_clients alignment (option/http.go +
//! common/httpclient): default selection, implicit default
//! outbound, empty-direct detour, redirects, pooling, and
//! HTTP/2 / HTTP/3 version handling through provider downloads.

use singbox::Engine;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SUBSCRIPTION: &str =
    r#"{"outbounds":[{"type":"socks","tag":"node","server":"127.0.0.1","server_port":1080}]}"#;

#[derive(Default)]
struct Seen {
    requests: Vec<String>,
    connections: usize,
}

fn header_of(request: &str, name: &str) -> Option<String> {
    request.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

/// Keep-alive HTTP/1.1 server: /sub serves the subscription,
/// /redir redirects to /sub, /loop redirects to itself,
/// /cross redirects to the same server via "localhost".
async fn http_server(seen: Arc<Mutex<Seen>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            seen.lock().unwrap().connections += 1;
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    // Read one request head.
                    let head_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let mut chunk = [0u8; 4096];
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    buf.drain(..head_end);
                    seen.lock().unwrap().requests.push(head.clone());
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let response = match path.as_str() {
                        "/redir" => "HTTP/1.1 302 Found\r\nLocation: /sub\r\nContent-Length: 0\r\n\r\n".to_string(),
                        "/loop" => "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_string(),
                        "/cross" => format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://localhost:{}/sub\r\nContent-Length: 0\r\n\r\n",
                            addr.port()
                        ),
                        _ => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            SUBSCRIPTION.len(),
                            SUBSCRIPTION
                        ),
                    };
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

async fn start(json: &str) -> Arc<Engine> {
    let engine = Engine::new(option::parse(json).unwrap());
    engine.start_inbounds().await.unwrap();
    engine
}

#[test]
fn http_client_parse_alignment() {
    // Version 1 rejects HTTP/2 tuning, version 0/2 rejects
    // QUIC-only tuning (option/http.go unknown fields).
    for config in [
        r#"{"http_clients":[{"tag":"a","version":1,"idle_timeout":"5s"}]}"#,
        r#"{"http_clients":[{"tag":"a","version":2,"initial_packet_size":1200}]}"#,
        r#"{"http_clients":[{"tag":"a","version":0,"disable_path_mtu_discovery":true}]}"#,
    ] {
        let err = option::parse(config).unwrap_err().to_string();
        assert!(err.contains("unknown field"), "{config}: {err}");
    }
    // Version 3 accepts the full tuning set.
    option::parse(
        r#"{"http_clients":[{"tag":"a","version":3,"idle_timeout":"5s",
            "keep_alive_period":"10s","stream_receive_window":"1MB",
            "connection_receive_window":2097152,"max_concurrent_streams":100,
            "initial_packet_size":1200,"disable_path_mtu_discovery":true}]}"#,
    )
    .unwrap();
    // An empty inline client does not conflict with
    // user_agent/download_detour (IsEmpty).
    option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "providers":[{"type":"remote","tag":"p","url":"https://example.com/sub",
              "user_agent":"agent","download_detour":"direct",
              "http_client":{"version":0}}]}"#,
    )
    .unwrap();
    // Lazy manager (H5): even the default (first) client
    // with a dangling detour parses; it is validated at
    // engine startup (start_http_client_manager), covered
    // by engine http_client tests.
    option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "http_clients":[{"tag":"used"},{"tag":"unused","detour":"missing"}]}"#,
    )
    .unwrap();
    option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "http_clients":[{"tag":"first","detour":"missing"}]}"#,
    )
    .unwrap();
}

#[tokio::test]
async fn default_http_client_is_first_entry() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let server = http_server(seen.clone()).await;
    let engine = start(&format!(
        r#"{{
          "http_clients":[
            {{"tag":"first","headers":{{"User-Agent":"first-agent"}}}},
            {{"tag":"second","headers":{{"User-Agent":"second-agent"}}}}
          ],
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://{server}/sub",
                         "update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#
    ))
    .await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    let seen = seen.lock().unwrap();
    assert_eq!(
        header_of(&seen.requests[0], "user-agent").as_deref(),
        Some("first-agent")
    );
}

#[tokio::test]
async fn implicit_default_client_uses_default_outbound() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let server = http_server(seen.clone()).await;
    // No http_clients: the implicit default goes through the
    // default outbound (route.final), here block, so the
    // download must not reach the server directly.
    let json = format!(
        r#"{{
          "outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"block","tag":"block"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://{server}/sub",
                         "update_interval":"-1s"}}],
          "route":{{"final":"block"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let result = engine.start_inbounds().await;
    assert!(result.is_err() || engine.provider_nodes("p").is_empty());
    assert_eq!(seen.lock().unwrap().connections, 0);

    // Same shape with final=direct downloads fine.
    let engine = start(&json.replace("\"final\":\"block\"", "\"final\":\"direct\"")).await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
}

#[tokio::test]
async fn empty_direct_detour_rejected_but_download_detour_exempt() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let server = http_server(seen.clone()).await;
    // Explicit http_client detour to an empty direct outbound
    // errors at dial time (common/dialer/detour.go).
    let json = format!(
        r#"{{
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://{server}/sub",
                         "http_client":{{"detour":"direct"}},"update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let result = engine.start_inbounds().await;
    assert!(result.is_err() || engine.provider_nodes("p").is_empty());
    assert_eq!(seen.lock().unwrap().connections, 0);

    // Legacy download_detour to the same outbound is exempt.
    let json = format!(
        r#"{{
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://{server}/sub",
                         "download_detour":"direct","update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#
    );
    let engine = start(&json).await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
}

#[tokio::test]
async fn redirects_pool_and_strip_sensitive_headers() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let server = http_server(seen.clone()).await;
    // Same-host redirect reuses the pooled connection.
    let engine = start(&format!(
        r#"{{
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://{server}/redir",
                         "update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#
    ))
    .await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.requests.len(), 2);
        assert_eq!(seen.connections, 1, "redirect must reuse the pool");
        assert!(header_of(&seen.requests[1], "referer").is_some_and(|r| r.contains("/redir")));
    }
    // Cross-host redirect strips the userinfo Authorization.
    let engine = start(&format!(
        r#"{{
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p",
                         "url":"http://user:pass@{server}/cross",
                         "update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#
    ))
    .await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    {
        let seen = seen.lock().unwrap();
        let first = &seen.requests[seen.requests.len() - 2];
        let second = &seen.requests[seen.requests.len() - 1];
        assert!(header_of(first, "authorization").is_some());
        assert!(header_of(second, "authorization").is_none());
    }
    // Redirect loop stops after 10 redirects (Go policy: the
    // 10th response's redirect is refused).
    let before = seen.lock().unwrap().requests.len();
    let json = format!(
        r#"{{
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://{server}/loop",
                         "update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let result = engine.start_inbounds().await;
    assert!(result.is_err() || engine.provider_nodes("p").is_empty());
    assert_eq!(seen.lock().unwrap().requests.len() - before, 10);
}

fn test_cert() -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    (cert_der, key_der)
}

fn tls_server_config(alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
    let (cert_der, key_der) = test_cert();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(config)
}

/// TLS server that only speaks HTTP/1.1 (ALPN http/1.1) and
/// records the ALPN list offered on each connection.
async fn tls_h1_server(offered: Arc<Mutex<Vec<Vec<String>>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_server_config(&[b"http/1.1"]));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let offered = offered.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let alpn: Vec<String> = stream
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|p| vec![String::from_utf8_lossy(p).into_owned()])
                    .unwrap_or_default();
                offered.lock().unwrap().push(alpn);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    SUBSCRIPTION.len(),
                    SUBSCRIPTION
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn http2_alpn_mismatch_falls_back_and_is_remembered() {
    let offered = Arc::new(Mutex::new(Vec::new()));
    let server = tls_h1_server(offered.clone()).await;
    // Version 0 (h2 + fallback), tls.enabled unset/false with
    // insecure retained, and a user ALPN that must be
    // overwritten per version.
    let engine = start(&format!(
        r#"{{
          "http_clients":[{{"tag":"c","version":0,
            "tls":{{"enabled":false,"insecure":true,"server_name":"localhost",
                    "alpn":["h2"]}}}}],
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"https://127.0.0.1:{}/sub",
                         "http_client":"c","update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#,
        server.port()
    ))
    .await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    // Second fetch: provider refresh CloseIdleConnections
    // swaps the managed epoch out (managed_transport.go),
    // so the fallback memory resets and h2 is retried
    // before falling back again (two connections).
    let before = offered.lock().unwrap().len();
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    assert_eq!(offered.lock().unwrap().len() - before, 2);
}

/// TLS server speaking HTTP/2 (ALPN h2).
async fn tls_h2_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_server_config(&[b"h2"]));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let Ok(mut connection) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    tokio::spawn(async move {
                        let _ = request;
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-length", SUBSCRIPTION.len().to_string())
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(response, false) {
                            let _ = send.send_data(bytes::Bytes::from(SUBSCRIPTION), true);
                        }
                    });
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn http2_pinned_with_tuning() {
    let server = tls_h2_server().await;
    let engine = start(&format!(
        r#"{{
          "http_clients":[{{"tag":"c","version":2,"disable_version_fallback":true,
            "idle_timeout":"30s","keep_alive_period":"10s",
            "stream_receive_window":"1MB","max_concurrent_streams":50,
            "tls":{{"insecure":true,"server_name":"localhost"}}}}],
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"https://127.0.0.1:{}/sub",
                         "http_client":"c","update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#,
        server.port()
    ))
    .await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
}

#[tokio::test]
async fn http2_zero_windows_mean_unset() {
    // H18: explicit 0 windows = unset in Go/reF1nd. Passing
    // initial_window_size(0) deadlocks h2 flow control and
    // the provider download times out. Both version:2 and
    // version omitted (0) share the h2 path.
    for version in [r#""version":2,"#, ""] {
        let server = tls_h2_server().await;
        let json = format!(
            r#"{{
              "http_clients":[{{"tag":"c",{version}
                "stream_receive_window":0,"connection_receive_window":0,
                "tls":{{"insecure":true,"server_name":"localhost"}}}}],
              "outbounds":[{{"type":"direct","tag":"direct"}}],
              "providers":[{{"type":"remote","tag":"p","url":"https://127.0.0.1:{}/sub",
                             "http_client":"c","update_interval":"-1s"}}],
              "route":{{"final":"direct"}}
            }}"#,
            server.port()
        );
        let engine = tokio::time::timeout(std::time::Duration::from_secs(20), start(&json))
            .await
            .expect("zero-window h2 download deadlocked");
        assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    }
}

/// HTTP/3 server on UDP (ALPN h3).
async fn h3_server() -> SocketAddr {
    let (cert_der, key_der) = test_cert();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(config)).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) =
                    h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                        .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((_request, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-length", SUBSCRIPTION.len().to_string())
                            .body(())
                            .unwrap();
                        let _ = stream.send_response(response).await;
                        let _ = stream.send_data(bytes::Bytes::from(SUBSCRIPTION)).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn http3_pinned_with_tuning() {
    let server = h3_server().await;
    let engine = start(&format!(
        r#"{{
          "http_clients":[{{"tag":"c","version":3,"disable_version_fallback":true,
            "idle_timeout":"30s","keep_alive_period":"10s",
            "initial_packet_size":1200,"disable_path_mtu_discovery":true,
            "tls":{{"insecure":true,"server_name":"localhost"}}}}],
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"https://127.0.0.1:{}/sub",
                         "http_client":"c","update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#,
        server.port()
    ))
    .await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
}

#[tokio::test]
async fn http3_fallback_races_to_http2() {
    // TCP serves h2 on the port; UDP has no listener, so the
    // HTTP/3 attempt stalls and the fallback_delay race must
    // deliver via HTTP/2 well before the handshake timeout.
    let server = tls_h2_server().await;
    let started = std::time::Instant::now();
    let engine = start(&format!(
        r#"{{
          "http_clients":[{{"tag":"c","version":3,"fallback_delay":"100ms",
            "tls":{{"insecure":true,"server_name":"localhost"}}}}],
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"https://127.0.0.1:{}/sub",
                         "http_client":"c","update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#,
        server.port()
    ))
    .await;
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
}
