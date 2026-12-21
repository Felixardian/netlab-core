//! Stage-2 services behavior: listen detour acceptance,
//! derp verify errors, resolved multiplicity, usbip dynamic
//! provider + ProvideUSBDevices URB forwarding, h2 bridge for
//! HTTP services, api endpoint-status/STUN/network-quality,
//! ccm OAuth refresh, oom recorder.

#![allow(deprecated)]

use singbox::Engine;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("singbox-rust-svc2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn http_raw(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk)).await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, text)
}

fn grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8];
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// gRPC-Web call; returns (grpc-status, first message payload).
async fn grpc_web(addr: SocketAddr, path: &str, payload: &[u8]) -> (i32, Vec<u8>) {
    let body = grpc_frame(payload);
    let (status, text) = http_raw(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(&body)
        ),
    )
    .await;
    assert_eq!(status, 200, "{text}");
    let grpc_status: i32 = text
        .split("grpc-status: ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|s| {
            s.trim_end_matches(|c: char| !c.is_ascii_digit() && c != '-')
                .parse()
                .ok()
        })
        .unwrap_or(-1);
    (grpc_status, text.into_bytes())
}

fn proto_string(field: u8, value: &str) -> Vec<u8> {
    let mut out = vec![(field << 3) | 2, value.len() as u8];
    out.extend_from_slice(value.as_bytes());
    out
}

#[tokio::test]
async fn listen_detour_accepted_and_validation_errors() {
    // Official services accept (and ignore) listen detour.
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "usbip-server", "tag": "usbip", "listen": "127.0.0.1",
         "listen_port": 0, "detour": "direct"}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    assert!(engine.service_addr("usbip").is_some());

    // derp verify_client_inbound unknown inbound: official text.
    let dir = temp_dir("derp-verify");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "derp", "tag": "derp", "listen": "127.0.0.1", "listen_port": 0,
              "config_path": {path:?},
              "verify_client_inbound": ["nope"]}}
          ]
        }}"#,
        path = dir.join("derp.json").to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    let error = engine.start_services().await.unwrap_err().to_string();
    assert!(
        error.contains("verify_client_inbound: inbound not found: nope"),
        "{error}"
    );

    // derp verify_client_endpoint unknown endpoint.
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "derp", "tag": "derp", "listen": "127.0.0.1", "listen_port": 0,
              "config_path": {path:?},
              "verify_client_endpoint": ["nope"]}}
          ]
        }}"#,
        path = dir.join("derp2.json").to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    let error = engine.start_services().await.unwrap_err().to_string();
    assert!(
        error.contains("verify_client_endpoint: endpoint not found: nope"),
        "{error}"
    );

    // Multiple resolved services rejected.
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "resolved", "tag": "r1", "listen": "127.0.0.1", "listen_port": 0},
        {"type": "resolved", "tag": "r2", "listen": "127.0.0.1", "listen_port": 0}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    let error = engine.start_services().await.unwrap_err().to_string();
    assert!(
        error.contains("multiple resolved service are not supported"),
        "{error}"
    );

    // usbip dynamic provider with devices is a config error.
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "usbip-server", "tag": "usbip", "listen": "127.0.0.1",
         "listen_port": 0, "provider": "dynamic",
         "devices": [{"bus_id": "1-2"}]}
      ]
    }"#;
    assert!(option::parse(config).is_err());
}

#[tokio::test]
async fn h2_bridge_ssm_api() {
    let config = r#"{
      "log": {"disabled": true},
      "inbounds": [
        {"type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1",
         "listen_port": 0, "network": "tcp", "method": "aes-128-gcm",
         "password": "unused", "managed": true}
      ],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "ssm-api", "tag": "ssm", "listen": "127.0.0.1", "listen_port": 0,
         "servers": {"/": "ss-in"}}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("ssm").unwrap();

    // h2c prior-knowledge request through the bridge.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("GET")
        .uri(format!("http://{addr}/server/v1/"))
        .body(())
        .unwrap();
    let (response, _send) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
        .await
        .expect("provide response head timeout")
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let mut text = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        text.extend_from_slice(&chunk);
    }
    assert!(String::from_utf8_lossy(&text).contains("\"apiVersion\":\"v1\""));

    // Known path, wrong method -> 405 (chi), incl /users/{name}.
    let (status, _) = http_raw(
        addr,
        "PATCH /server/v1/users/alice HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 405);
    let (status, _) = http_raw(
        addr,
        "DELETE /server/v1/stats HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 405);
}

/// S7: h2 bridge streams request bodies with no bridge cap
/// (handler limits apply: realm's official RequestSize(4096)
/// answers 413), and connection upgrades are not tunneled
/// over h2 (no RFC 8441 superset; upstream Go cannot hijack
/// an h2 stream, so DERP answers its own 426).
#[tokio::test]
async fn h2_bridge_streaming_body_and_no_upgrade_tunnel() {
    let dir = temp_dir("h2-bridge");
    // DERP requires TLS upstream; self-signed localhost cert.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let tls = format!(
        r#"{{"enabled":true,"server_name":"localhost","certificate":{},"key":{}}}"#,
        serde_json::to_string(&cert.cert.pem().lines().collect::<Vec<_>>()).unwrap(),
        serde_json::to_string(&cert.key_pair.serialize_pem().lines().collect::<Vec<_>>()).unwrap()
    );
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "hysteria-realm", "tag": "realm", "listen": "127.0.0.1",
             "listen_port": 0,
             "users": [{{"name": "bob", "token": "realm-token", "max_realms": 1}}]}},
            {{"type": "derp", "tag": "derp", "listen": "127.0.0.1",
             "listen_port": 0, "config_path": {path:?}, "tls": {tls}}}
          ]
        }}"#,
        path = dir.join("derp.json").to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let realm = engine.service_addr("realm").unwrap();
    let derp = engine.service_addr("derp").unwrap();

    async fn h2_client(
        addr: SocketAddr,
    ) -> (
        h2::client::SendRequest<bytes::Bytes>,
        tokio::task::JoinHandle<()>,
    ) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (client, connection) = h2::client::handshake(tcp).await.unwrap();
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        (client, task)
    }
    async fn h2_body(response: http::Response<h2::RecvStream>) -> String {
        let mut body = response.into_body();
        let mut text = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            text.extend_from_slice(&chunk);
        }
        String::from_utf8_lossy(&text).into_owned()
    }

    // Register with no content-length: body streams to the
    // handler chunked and registers normally.
    let (mut client, _conn) = h2_client(realm).await;
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("http://{realm}/v1/myrealm/"))
        .header("authorization", "Bearer realm-token")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(request, false).unwrap();
    send.send_data(
        bytes::Bytes::from_static(br#"{"addresses":["127.0.0.1:443"]}"#),
        true,
    )
    .unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
        .await
        .expect("realm register timeout")
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(h2_body(response).await.contains("session_id"));

    // Declared 100MiB body, only 1KiB sent: the handler's
    // 4096 limit answers 413 immediately. The old bridge
    // buffered the whole body (64MiB cap) before the handler
    // ever saw the request, so no response could arrive here.
    let (mut client, _conn) = h2_client(realm).await;
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("http://{realm}/v1/other/"))
        .header("authorization", "Bearer realm-token")
        .header("content-length", "104857600")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(request, false).unwrap();
    send.send_data(bytes::Bytes::from(vec![b'x'; 1024]), false)
        .unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
        .await
        .expect("streaming 413 timeout")
        .unwrap();
    assert_eq!(response.status(), 413);

    // Chunked (no content-length) body over the handler limit.
    let (mut client, _conn) = h2_client(realm).await;
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("http://{realm}/v1/other/"))
        .header("authorization", "Bearer realm-token")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(request, false).unwrap();
    send.send_data(bytes::Bytes::from(vec![b'x'; 5000]), true)
        .unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
        .await
        .expect("chunked 413 timeout")
        .unwrap();
    assert_eq!(response.status(), 413);

    // DERP upgrade over h2: no tunnel, handler 426 (the old
    // RFC 8441 superset answered 200 and piped frames).
    #[derive(Debug)]
    struct NoVerify;
    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let mut tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let tcp = TcpStream::connect(derp).await.unwrap();
    let tls_stream = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (mut client, connection) = h2::client::handshake(tls_stream).await.unwrap();
    let _conn = tokio::spawn(async move {
        let _ = connection.await;
    });
    // Server must not advertise RFC 8441 extended CONNECT.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!client.is_extended_connect_protocol_enabled());
    let request = http::Request::builder()
        .method("GET")
        .uri("https://localhost/derp")
        .body(())
        .unwrap();
    let (response, _send) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
        .await
        .expect("derp upgrade timeout")
        .unwrap();
    assert_eq!(response.status(), 426);
}

#[tokio::test]
async fn api_endpoint_status_and_unary_errors() {
    // OpenVPN client endpoint without credentials: async
    // start publishes an auth-pending challenge before any
    // connect attempt; status stream reports it; challenge
    // submit without a challenge ID reports
    // FailedPrecondition; tailscale unary reports endpoint
    // not found.
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "endpoints": [
        {"type": "openvpn-client", "tag": "ovpn", "server": "127.0.0.1",
         "server_port": 1, "network": "tcp"}
      ],
      "services": [
        {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("api").unwrap();

    // SubscribeOpenVPNStatus via gRPC-Web: first update carries
    // the endpoint tag and a state. Read with a timeout since
    // the stream stays open.
    let body = grpc_frame(&[]);
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            format!(
                "POST /daemon.StartedService/SubscribeOpenVPNStatus HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(&body).await.unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline && !String::from_utf8_lossy(&raw).contains("ovpn") {
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            stream.read(&mut chunk),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.contains("ovpn"), "{text}");
    assert!(
        text.contains("connecting")
            || text.contains("auth-pending")
            || text.contains("error")
            || text.contains("connected"),
        "{text}"
    );
    drop(stream);

    // SubmitOpenVPNChallengeResponse for unknown endpoint: NotFound (5).
    let payload = proto_string(1, "nope");
    let (status, _) = grpc_web(
        addr,
        "/daemon.StartedService/SubmitOpenVPNChallengeResponse",
        &payload,
    )
    .await;
    assert_eq!(status, 5);
    // For the real endpoint: FailedPrecondition (9); the
    // auth-pending challenge exists but the submission
    // carries no matching challenge ID.
    let payload = proto_string(1, "ovpn");
    let (status, _) = grpc_web(
        addr,
        "/daemon.StartedService/SubmitOpenVPNChallengeResponse",
        &payload,
    )
    .await;
    assert_eq!(status, 9);
    // Legacy OpenConnect submit delegates to the generic
    // VPNAuth dispatch with no per-protocol type check
    // (daemon started_service_vpn.go): an OpenVPN endpoint
    // is a VPNAuthEndpoint, so this is the same
    // FailedPrecondition (9), not InvalidArgument. The
    // InvalidArgument path is for non-VPN endpoints
    // (covered by auth_dispatch_resolve_errors).
    let (status, _) = grpc_web(
        addr,
        "/daemon.StartedService/SubmitOpenConnectAuthResponse",
        &payload,
    )
    .await;
    assert_eq!(status, 9);
    // TailscaleLogout unknown endpoint: NotFound (5);
    // existing non-tailscale endpoint: InvalidArgument (3).
    let (status, _) = grpc_web(addr, "/daemon.StartedService/TailscaleLogout", &payload).await;
    assert_eq!(status, 3);
    let payload = proto_string(1, "nope");
    let (status, _) = grpc_web(addr, "/daemon.StartedService/TailscaleLogout", &payload).await;
    assert_eq!(status, 5);
}

#[tokio::test]
async fn api_stun_test_against_mock_server() {
    // Mock STUN server: binding success with XOR-MAPPED only
    // (no OTHER-ADDRESS -> natTypeSupported false, Done).
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, source)) = socket.recv_from(&mut buf).await {
            if n < 20 {
                continue;
            }
            let mut response = Vec::new();
            response.extend_from_slice(&0x0101u16.to_be_bytes());
            response.extend_from_slice(&12u16.to_be_bytes());
            response.extend_from_slice(&0x2112A442u32.to_be_bytes());
            response.extend_from_slice(&buf[8..20]);
            // XOR-MAPPED-ADDRESS 192.0.2.1:12345
            response.extend_from_slice(&0x0020u16.to_be_bytes());
            response.extend_from_slice(&8u16.to_be_bytes());
            response.push(0);
            response.push(1);
            response.extend_from_slice(&(12345u16 ^ 0x2112).to_be_bytes());
            let ip = u32::from_be_bytes([192, 0, 2, 1]) ^ 0x2112A442;
            response.extend_from_slice(&ip.to_be_bytes());
            let _ = socket.send_to(&response, source).await;
        }
    });
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("api").unwrap();
    // STUNTestRequest{server=1, outboundTag=2}
    let mut payload = proto_string(1, &stun_addr.to_string());
    payload.extend_from_slice(&proto_string(2, "direct"));
    let (status, raw) = grpc_web(addr, "/daemon.StartedService/StartSTUNTest", &payload).await;
    assert_eq!(status, 0);
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(text.contains("192.0.2.1:12345"), "{text}");

    // Unknown outbound: NotFound.
    let mut payload = proto_string(1, &stun_addr.to_string());
    payload.extend_from_slice(&proto_string(2, "nope"));
    let (status, _) = grpc_web(addr, "/daemon.StartedService/StartSTUNTest", &payload).await;
    assert_eq!(status, 5);
}

#[tokio::test]
async fn api_network_quality_against_mock() {
    // Mock mensura config + download/upload endpoints.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 65536];
                // Read head, then body per content-length.
                let head_end = loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                let content_length: usize = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                while raw.len() - head_end < content_length {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                }
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body: Vec<u8> = match path.as_str() {
                    "/config" => format!(
                        r#"{{"version":1,"urls":{{"small_https_download_url":"http://{mock_addr}/small","large_https_download_url":"http://{mock_addr}/large","https_upload_url":"http://{mock_addr}/upload"}}}}"#
                    )
                    .into_bytes(),
                    "/small" => vec![0u8; 1024],
                    "/large" => vec![0u8; 2 * 1024 * 1024],
                    _ => b"ok".to_vec(),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            });
        }
    });
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("api").unwrap();
    // NetworkQualityTestRequest{configURL=1, outboundTag=2, maxRuntimeSeconds=4}
    let mut payload = proto_string(1, &format!("http://{mock_addr}/config"));
    payload.extend_from_slice(&proto_string(2, "direct"));
    payload.extend_from_slice(&[0x20, 10]);
    let (status, raw) = grpc_web(
        addr,
        "/daemon.StartedService/StartNetworkQualityTest",
        &payload,
    )
    .await;
    assert_eq!(status, 0);
    // Final progress isFinal (field 8 varint 1 = 0x40 0x01).
    assert!(
        raw.windows(2).any(|w| w == [0x40, 0x01]),
        "no final progress: {raw:02x?}"
    );
}

#[tokio::test]
async fn usbip_dynamic_provide_and_urb_forward() {
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0},
        {"type": "usbip-server", "tag": "usbip", "listen": "127.0.0.1",
         "listen_port": 0, "provider": "dynamic"}
      ]
    }"#;
    let engine = Arc::new(Engine::new(option::parse(config).unwrap()));
    engine.start_services().await.unwrap();
    let api_addr = engine.service_addr("api").unwrap();
    let usbip_addr = engine.service_addr("usbip").unwrap();

    // ProvideUSBDevices over native h2 bidi.
    let tcp = TcpStream::connect(api_addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("POST")
        .uri(format!(
            "http://{api_addr}/daemon.StartedService/ProvideUSBDevices"
        ))
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(request, false).unwrap();
    // Attach: USBProviderMessage{attach=1{serverTag=1, descriptor=2{deviceId=1,...}}}
    let mut descriptor = proto_string(1, "1-2");
    descriptor.extend_from_slice(&[0x10, 1]); // busNum
    descriptor.extend_from_slice(&[0x18, 2]); // devNum
    descriptor.extend_from_slice(&[0x20, 3]); // speed high
    descriptor.extend_from_slice(&[0x28, 0x81, 0x04]); // vendorId 0x0481 varint
    descriptor.extend_from_slice(&[0x30, 0x01]); // productId
    let mut attach = proto_string(1, "usbip");
    attach.push(0x12);
    attach.push(descriptor.len() as u8);
    attach.extend_from_slice(&descriptor);
    let mut message = vec![0x0a, attach.len() as u8];
    message.extend_from_slice(&attach);
    send.send_data(bytes::Bytes::from(grpc_frame(&message)), false)
        .unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let mut received: Vec<u8> = Vec::new();
    async fn read_grpc_message(body: &mut h2::RecvStream, buffered: &mut Vec<u8>) -> Vec<u8> {
        loop {
            if buffered.len() >= 5 {
                let len = u32::from_be_bytes(buffered[1..5].try_into().unwrap()) as usize;
                if buffered.len() >= 5 + len {
                    let message = buffered[5..5 + len].to_vec();
                    buffered.drain(..5 + len);
                    return message;
                }
            }
            let chunk = body.data().await.unwrap().unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            buffered.extend_from_slice(&chunk);
        }
    }
    let ready = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_grpc_message(&mut body, &mut received),
    )
    .await
    .unwrap();
    // USBServerMessage{ready=1{deviceId=1, busId=2}}
    assert!(
        String::from_utf8_lossy(&ready).contains("1-2"),
        "{ready:02x?}"
    );

    // Devlist now shows the device.
    let mut stream = TcpStream::connect(usbip_addr).await.unwrap();
    stream
        .write_all(&[0x01, 0x11, 0x80, 0x05, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut header = [0u8; 12];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_exact(&mut header),
    )
    .await
    .expect("devlist timeout")
    .unwrap();
    assert_eq!(u32::from_be_bytes(header[8..12].try_into().unwrap()), 1);
    let mut device = vec![0u8; 312];
    stream.read_exact(&mut device).await.unwrap();
    assert_eq!(&device[256..259], b"1-2");
    drop(stream);

    // Import + CMD_SUBMIT (control IN, setup GET_DESCRIPTOR)
    // forwarded to the provider; answer with inData.
    let mut import_stream = TcpStream::connect(usbip_addr).await.unwrap();
    let mut request = vec![0x01, 0x11, 0x80, 0x03, 0, 0, 0, 0];
    let mut bus_id = [0u8; 32];
    bus_id[..3].copy_from_slice(b"1-2");
    request.extend_from_slice(&bus_id);
    import_stream.write_all(&request).await.unwrap();
    let mut header = [0u8; 8];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        import_stream.read_exact(&mut header),
    )
    .await
    .expect("import timeout")
    .unwrap();
    assert_eq!(header, [0x01, 0x11, 0x00, 0x03, 0, 0, 0, 0]);
    let mut device = vec![0u8; 312];
    import_stream.read_exact(&mut device).await.unwrap();

    let mut urb = Vec::new();
    urb.extend_from_slice(&1u32.to_be_bytes()); // CMD_SUBMIT
    urb.extend_from_slice(&42u32.to_be_bytes()); // seqnum
    urb.extend_from_slice(&((1u32 << 16) | 2).to_be_bytes()); // devid
    urb.extend_from_slice(&1u32.to_be_bytes()); // direction IN
    urb.extend_from_slice(&0u32.to_be_bytes()); // ep 0
    urb.extend_from_slice(&0u32.to_be_bytes()); // transfer flags
    urb.extend_from_slice(&18u32.to_be_bytes()); // buffer length
    urb.extend_from_slice(&0i32.to_be_bytes()); // start frame
    urb.extend_from_slice(&0i32.to_be_bytes()); // packets
    urb.extend_from_slice(&0i32.to_be_bytes()); // interval
    urb.extend_from_slice(&[0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00]); // setup
    import_stream.write_all(&urb).await.unwrap();

    // Provider receives urbRequest (field 2).
    let urb_request = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_grpc_message(&mut body, &mut received),
    )
    .await
    .unwrap();
    assert_eq!(urb_request[0], 0x12, "{urb_request:02x?}");
    assert!(String::from_utf8_lossy(&urb_request).contains("1-2"));

    // Reply urbResponse{deviceId=1, seq=2, status=3, actualLength=4, inData=5}
    let mut response_msg = proto_string(1, "1-2");
    response_msg.extend_from_slice(&[0x10, 1]); // seq 1
    response_msg.extend_from_slice(&[0x20, 4]); // actualLength 4
    response_msg.extend_from_slice(&[0x2a, 4, 0x12, 0x01, 0x00, 0x02]); // inData
    let mut message = vec![0x1a, response_msg.len() as u8];
    message.extend_from_slice(&response_msg);
    send.send_data(bytes::Bytes::from(grpc_frame(&message)), false)
        .unwrap();

    // RET_SUBMIT back on the import connection.
    let mut ret = [0u8; 48];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        import_stream.read_exact(&mut ret),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(u32::from_be_bytes(ret[0..4].try_into().unwrap()), 3);
    assert_eq!(u32::from_be_bytes(ret[4..8].try_into().unwrap()), 42);
    assert_eq!(i32::from_be_bytes(ret[20..24].try_into().unwrap()), 0);
    assert_eq!(u32::from_be_bytes(ret[24..28].try_into().unwrap()), 4);
    let mut data = [0u8; 4];
    import_stream.read_exact(&mut data).await.unwrap();
    assert_eq!(data, [0x12, 0x01, 0x00, 0x02]);
}

#[tokio::test]
async fn ccm_oauth_refresh_chain() {
    // Mock upstream: token endpoint + api endpoint recording
    // the Authorization header.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let seen_auth = Arc::new(std::sync::Mutex::new(String::new()));
    {
        let seen_auth = seen_auth.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen_auth = seen_auth.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 16384];
                    let head_end = loop {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => raw.extend_from_slice(&chunk[..n]),
                        }
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                    let content_length: usize = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    while raw.len() - head_end < content_length {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => raw.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let body = if path.contains("oauth/token") {
                        r#"{"access_token":"fresh-token","refresh_token":"fresh-refresh","expires_in":3600}"#
                            .to_string()
                    } else {
                        for line in head.lines() {
                            if line.to_ascii_lowercase().starts_with("authorization:") {
                                *seen_auth.lock().unwrap() =
                                    line.split_once(':').unwrap().1.trim().to_string();
                            }
                        }
                        r#"{"id":"msg_1","model":"claude-test","usage":{"input_tokens":1,"output_tokens":1}}"#
                            .to_string()
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
    }
    let dir = temp_dir("ccm-refresh");
    let credentials_path = dir.join("credentials.json");
    // Expired access token (expiresAt in the past).
    std::fs::write(
        &credentials_path,
        r#"{"claudeAiOauth":{"accessToken":"stale-token","refreshToken":"old-refresh","expiresAt":1000}}"#,
    )
    .unwrap();
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "ccm", "tag": "ccm", "listen": "127.0.0.1", "listen_port": 0,
              "credential_path": {path:?},
              "users": [{{"name": "alice", "token": "alice-key"}}]}}
          ]
        }}"#,
        path = credentials_path.to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.set_credential_proxy_upstream("ccm", &format!("http://{mock_addr}"));
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("ccm").unwrap();
    let request_body = r#"{"model":"claude-test","messages":[]}"#;
    let (status, _) = http_raw(
        addr,
        &format!(
            "POST /v1/messages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer alice-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{request_body}",
            request_body.len()
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(seen_auth.lock().unwrap().as_str(), "Bearer fresh-token");
    // Refreshed credentials persisted.
    let persisted: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&credentials_path).unwrap()).unwrap();
    assert_eq!(persisted["claudeAiOauth"]["accessToken"], "fresh-token");
    assert_eq!(persisted["claudeAiOauth"]["refreshToken"], "fresh-refresh");
}

#[tokio::test]
async fn oom_recorder_host_api() {
    let dir = temp_dir("oom-recorder");
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "oom-killer", "tag": "oom", "memory_limit": "1GB",
         "min_interval": "100ms", "max_interval": "200ms"}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.set_oom_recorder_path(dir.to_str().unwrap()).unwrap();
    engine.start_services().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    let draft = dir.join("oom_draft");
    assert!(draft.join("metadata.json").exists());
    assert!(draft.join("events.jsonl").exists());
    let report = engine.write_oom_report().unwrap();
    assert!(std::path::Path::new(&report).join("events.jsonl").exists());
}
