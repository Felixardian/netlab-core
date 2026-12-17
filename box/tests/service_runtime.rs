//! Service runtimes real chains: ssm-api user CRUD + traffic
//! through a managed shadowsocks inbound, hysteria-realm
//! register/events/connect flow, derp frame relay between two
//! mock clients over TLS, resolved DNS listener, api gRPC-Web,
//! usbip devlist/import, ccm/ocm credential proxy against a
//! mock upstream, oom-killer startup validation.
//! Reference: service/{ssmapi,derp,resolved,api,usbip,
//! oomkiller}, protocol/hysteria2/realm_server.go, SBR
//! service/{ccm,ocm}.

#![allow(deprecated)]

use singbox::Engine;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("singbox-rust-svc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Raw HTTP/1.1 request; returns (status, headers+body text).
async fn http_raw(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk)).await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&raw).into_owned();
                if let Some(pos) = text.find("\r\n\r\n") {
                    let head = text[..pos].to_ascii_lowercase();
                    if let Some(len) = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                    {
                        if raw.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, text)
}

fn http_body(text: &str) -> &str {
    text.split("\r\n\r\n").nth(1).unwrap_or("")
}

async fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, serde_json::Value) {
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(bearer) = bearer {
        request.push_str(&format!("Authorization: Bearer {bearer}\r\n"));
    }
    if let Some(body) = body {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    request.push_str("\r\n");
    if let Some(body) = body {
        request.push_str(body);
    }
    let (status, text) = http_raw(addr, &request).await;
    let value = serde_json::from_str(http_body(&text)).unwrap_or(serde_json::Value::Null);
    (status, value)
}

#[tokio::test]
async fn ssm_api_users_and_traffic_chain() {
    let echo = echo_server().await;
    let dir = temp_dir("ssm");
    let cache_path = dir.join("ssm-cache.json");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "inbounds": [
            {{"type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1",
              "listen_port": 0, "network": "tcp", "method": "aes-128-gcm",
              "password": "unused", "managed": true}},
            {{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 0}}
          ],
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "ssm-api", "tag": "ssm", "listen": "127.0.0.1", "listen_port": 0,
              "servers": {{"/": "ss-in"}}, "cache_path": {cache:?}}}
          ]
        }}"#,
        cache = cache_path.to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let addrs = engine.start_all_inbounds().await.unwrap();
    let ss_port = addrs["ss-in"].port();
    let api = engine.service_addr("ssm").unwrap();

    let (status, body) = http_json(api, "GET", "/server/v1/", None, None).await;
    assert_eq!(status, 200);
    assert_eq!(body["apiVersion"], "v1");

    // Create user, duplicate rejected with official text.
    let (status, _) = http_json(
        api,
        "POST",
        "/server/v1/users",
        None,
        Some(r#"{"username":"alice","uPSK":"alice-pass"}"#),
    )
    .await;
    assert_eq!(status, 201);
    let dup_body = r#"{"username":"alice","uPSK":"x"}"#;
    let (status, text) = http_raw(
        api,
        &format!(
            "POST /server/v1/users HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dup_body}",
            dup_body.len()
        ),
    )
    .await;
    assert_eq!(status, 400);
    assert!(text.contains("user alice already exists"), "{text}");

    // Real chain: second engine dials through ss-in as alice.
    let client_config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "inbounds": [{{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}}],
          "outbounds": [{{"type": "shadowsocks", "tag": "proxy", "server": "127.0.0.1",
            "server_port": {ss_port}, "method": "aes-128-gcm", "password": "alice-pass"}}]
        }}"#
    );
    let client = Engine::new(option::parse(&client_config).unwrap());
    client.start_services().await.unwrap();
    let client_addrs = client.start_all_inbounds().await.unwrap();
    let mixed = client_addrs["in"];
    // SOCKS5 handshake to echo server.
    let mut stream = TcpStream::connect(mixed).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).await.unwrap();
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "socks connect failed: {reply:?}");
    stream.write_all(b"hello-ssm").await.unwrap();
    let mut echoed = [0u8; 9];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello-ssm");
    drop(stream);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let (status, stats) = http_json(api, "GET", "/server/v1/stats", None, None).await;
    assert_eq!(status, 200);
    assert!(stats["uplinkBytes"].as_u64().unwrap() >= 9, "{stats}");
    assert!(stats["downlinkBytes"].as_u64().unwrap() >= 9, "{stats}");
    assert_eq!(stats["tcpSessions"].as_u64().unwrap(), 1);
    assert_eq!(stats["users"][0]["username"], "alice");
    assert_eq!(stats["users"][0]["uPSK"], "");

    // Update password, delete user, 404s.
    let (status, _) = http_json(
        api,
        "PUT",
        "/server/v1/users/alice",
        None,
        Some(r#"{"uPSK":"new-pass"}"#),
    )
    .await;
    assert_eq!(status, 204);
    let (status, user) = http_json(api, "GET", "/server/v1/users/alice", None, None).await;
    assert_eq!(status, 200);
    assert_eq!(user["uPSK"], "new-pass");
    let (status, _) = http_json(api, "DELETE", "/server/v1/users/alice", None, None).await;
    assert_eq!(status, 204);
    let (status, _) = http_json(api, "GET", "/server/v1/users/alice", None, None).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn hysteria_realm_register_connect_flow() {
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "hysteria-realm", "tag": "realm", "listen": "127.0.0.1",
         "listen_port": 0,
         "users": [{"name": "bob", "token": "realm-token", "max_realms": 1}]}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("realm").unwrap();

    // Bad token and bad realm name.
    let (status, body) = http_json(
        addr,
        "POST",
        "/v1/myrealm/",
        Some("wrong"),
        Some(r#"{"addresses":["127.0.0.1:443"]}"#),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "invalid_token");
    let (status, body) = http_json(
        addr,
        "POST",
        "/v1/-bad/",
        Some("realm-token"),
        Some(r#"{"addresses":["127.0.0.1:443"]}"#),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["message"], "invalid realm name");

    // Register.
    let (status, body) = http_json(
        addr,
        "POST",
        "/v1/myrealm/",
        Some("realm-token"),
        Some(r#"{"addresses":["127.0.0.1:443"]}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let session_id = body["session_id"].as_str().unwrap().to_string();
    assert_eq!(session_id.len(), 32);
    assert_eq!(body["ttl"], 60);

    // Duplicate register -> 409; second realm over limit -> 429.
    let (status, body) = http_json(
        addr,
        "POST",
        "/v1/myrealm/",
        Some("realm-token"),
        Some(r#"{"addresses":["127.0.0.1:443"]}"#),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(body["error"], "realm_taken");
    let (status, body) = http_json(
        addr,
        "POST",
        "/v1/other/",
        Some("realm-token"),
        Some(r#"{"addresses":["127.0.0.1:443"]}"#),
    )
    .await;
    assert_eq!(status, 429);
    assert_eq!(body["error"], "realm_limit_reached");

    // SSE events subscription in background.
    let events_addr = addr;
    let events_session = session_id.clone();
    let events_task = tokio::spawn(async move {
        let mut stream = TcpStream::connect(events_addr).await.unwrap();
        let request = format!(
            "GET /v1/myrealm/events HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {events_session}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk))
                .await
            {
                Ok(Ok(n)) if n > 0 => {
                    raw.extend_from_slice(&chunk[..n]);
                    if String::from_utf8_lossy(&raw).contains("punch") {
                        break;
                    }
                }
                _ => break,
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // Connect attempt; answer it via connects/{nonce}.
    let nonce = "0123456789abcdef0123456789abcdef";
    let obfs = "ab".repeat(32);
    let connect_body =
        format!(r#"{{"addresses":["127.0.0.1:8443"],"nonce":"{nonce}","obfs":"{obfs}"}}"#);
    let connect_task = tokio::spawn(async move {
        http_json(
            addr,
            "POST",
            "/v1/myrealm/connect",
            Some("realm-token"),
            Some(&connect_body),
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (status, _) = http_json(
        addr,
        "POST",
        &format!("/v1/myrealm/connects/{nonce}"),
        Some(&session_id),
        Some(r#"{"addresses":["127.0.0.1:9443"]}"#),
    )
    .await;
    assert_eq!(status, 204);
    let (status, body) = connect_task.await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["addresses"][0], "127.0.0.1:9443");
    assert_eq!(body["nonce"], nonce);
    let events = events_task.await.unwrap();
    assert!(events.contains("event: punch"), "{events}");
    assert!(events.contains(nonce), "{events}");

    // Heartbeat + deregister.
    let (status, body) = http_json(
        addr,
        "POST",
        "/v1/myrealm/heartbeat",
        Some(&session_id),
        Some("{}"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["ttl"], 60);
    let (status, _) = http_json(addr, "DELETE", "/v1/myrealm/", Some(&session_id), None).await;
    assert_eq!(status, 204);
    // Connect to gone realm -> 404.
    let (status, body) = http_json(
        addr,
        "POST",
        "/v1/myrealm/connect",
        Some("realm-token"),
        Some(&format!(
            r#"{{"addresses":["127.0.0.1:8443"],"nonce":"{nonce}","obfs":"{obfs}"}}"#
        )),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(body["error"], "realm_not_found");
}

fn tls_inbound_json() -> String {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_lines: Vec<String> = cert.cert.pem().lines().map(str::to_string).collect();
    let key_lines: Vec<String> = cert
        .key_pair
        .serialize_pem()
        .lines()
        .map(str::to_string)
        .collect();
    format!(
        r#"{{"enabled":true,"server_name":"localhost","certificate":{},"key":{}}}"#,
        serde_json::to_string(&cert_lines).unwrap(),
        serde_json::to_string(&key_lines).unwrap()
    )
}

struct DerpMockClient {
    stream: tokio_rustls::client::TlsStream<TcpStream>,
    public: [u8; 32],
    server_public: [u8; 32],
}

impl DerpMockClient {
    async fn connect(addr: SocketAddr, private: [u8; 32]) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates([]);
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut stream = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        stream
            .write_all(
                b"GET /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();
        // Read 101 head.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        assert!(head.contains("101"), "{head}");
        assert!(head.contains("Derp-Version: 2"), "{head}");
        // FrameServerKey
        let (frame_type, payload) = Self::read_frame(&mut stream).await;
        assert_eq!(frame_type, 0x01);
        assert_eq!(&payload[..8], b"DERP\xf0\x9f\x94\x91");
        let server_public: [u8; 32] = payload[8..40].try_into().unwrap();
        let public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private)).to_bytes();
        // FrameClientInfo
        let info = serde_json::json!({ "version": 2 }).to_string();
        let nonce = [3u8; 24];
        use crypto_box::aead::{Aead, Payload};
        let salsa = crypto_box::SalsaBox::new(
            &crypto_box::PublicKey::from(server_public),
            &crypto_box::SecretKey::from(private),
        );
        let sealed = salsa
            .encrypt(
                crypto_box::Nonce::from_slice(&nonce),
                Payload {
                    msg: info.as_bytes(),
                    aad: &[],
                },
            )
            .unwrap();
        let mut payload = public.to_vec();
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&sealed);
        Self::write_frame(&mut stream, 0x02, &payload).await;
        // FrameServerInfo
        let (frame_type, payload) = Self::read_frame(&mut stream).await;
        assert_eq!(frame_type, 0x03);
        let opened = salsa
            .decrypt(
                crypto_box::Nonce::from_slice(&payload[..24]),
                Payload {
                    msg: &payload[24..],
                    aad: &[],
                },
            )
            .unwrap();
        let server_info: serde_json::Value = serde_json::from_slice(&opened).unwrap();
        assert_eq!(server_info["version"], 2);
        Self {
            stream,
            public,
            server_public,
        }
    }

    async fn read_frame(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> (u8, Vec<u8>) {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await.unwrap();
        let len = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        (header[0], payload)
    }

    async fn write_frame(
        stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
        frame_type: u8,
        payload: &[u8],
    ) {
        let mut frame = vec![frame_type];
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
    }
}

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
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn derp_relay_between_clients() {
    let dir = temp_dir("derp");
    let config_path = dir.join("derp.json");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "derp", "tag": "derp", "listen": "127.0.0.1", "listen_port": 0,
              "config_path": {path:?}, "tls": {tls},
              "stun": {{"enabled": true, "listen": "127.0.0.1", "listen_port": 0}}}}
          ]
        }}"#,
        path = config_path.to_string_lossy(),
        tls = tls_inbound_json()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("derp").unwrap();
    // Key file generated in official format.
    let key_file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert!(key_file["PrivateKey"]
        .as_str()
        .unwrap()
        .starts_with("privkey:"));

    let mut alice = DerpMockClient::connect(addr, [11u8; 32]).await;
    let mut bob = DerpMockClient::connect(addr, [22u8; 32]).await;
    assert_eq!(alice.server_public, bob.server_public);

    // Alice -> Bob packet relay (FrameSendPacket -> RecvPacket v2).
    let mut payload = bob.public.to_vec();
    payload.extend_from_slice(b"wireguard-packet");
    DerpMockClient::write_frame(&mut alice.stream, 0x04, &payload).await;
    let (frame_type, payload) = DerpMockClient::read_frame(&mut bob.stream).await;
    assert_eq!(frame_type, 0x05);
    assert_eq!(&payload[..32], &alice.public);
    assert_eq!(&payload[32..], b"wireguard-packet");

    // Ping -> Pong echo.
    DerpMockClient::write_frame(&mut alice.stream, 0x12, b"12345678").await;
    let (frame_type, payload) = DerpMockClient::read_frame(&mut alice.stream).await;
    assert_eq!(frame_type, 0x13);
    assert_eq!(payload, b"12345678");

    // Send to unknown peer -> PeerGone notHere (0x01).
    let mut payload = vec![9u8; 32];
    payload.extend_from_slice(b"x");
    DerpMockClient::write_frame(&mut alice.stream, 0x04, &payload).await;
    let (frame_type, payload) = DerpMockClient::read_frame(&mut alice.stream).await;
    assert_eq!(frame_type, 0x08);
    assert_eq!(payload[32], 0x01);
}

#[tokio::test]
async fn derp_verify_client_url_admission() {
    // Admission controller: allow only the first client's key.
    let admission = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admission_addr = admission.local_addr().unwrap();
    let allowed_key = {
        let public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([11u8; 32])).to_bytes();
        format!(
            "nodekey:{}",
            public
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    };
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = admission.accept().await {
            let allowed_key = allowed_key.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&chunk[..n]);
                            let text = String::from_utf8_lossy(&raw).into_owned();
                            if let Some(head_end) = text.find("\r\n\r\n") {
                                let length = text[..head_end]
                                    .lines()
                                    .find_map(|line| {
                                        line.to_ascii_lowercase()
                                            .strip_prefix("content-length:")
                                            .and_then(|v| v.trim().parse::<usize>().ok())
                                    })
                                    .unwrap_or(0);
                                if raw.len() >= head_end + 4 + length {
                                    break;
                                }
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&raw).into_owned();
                assert!(text.starts_with("POST /admit "), "{text}");
                let allow = text.contains(&allowed_key);
                let body = format!("{{\"Allow\":{allow}}}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    let dir = temp_dir("derp-verify");
    let config_path = dir.join("derp.json");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "derp", "tag": "derp", "listen": "127.0.0.1", "listen_port": 0,
              "config_path": {path:?}, "tls": {tls},
              "verify_client_url": [{{"url": "http://{admission_addr}/admit"}}]}}
          ]
        }}"#,
        path = config_path.to_string_lossy(),
        tls = tls_inbound_json()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("derp").unwrap();
    // Allowed client completes handshake.
    let _alice = DerpMockClient::connect(addr, [11u8; 32]).await;
    // Denied client: server closes before ServerInfo; the mock
    // connect panics on EOF, so run it in a task and expect Err.
    let denied = tokio::spawn(async move {
        DerpMockClient::connect(addr, [22u8; 32]).await;
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(30), denied)
            .await
            .expect("denied connect hung")
            .is_err(),
        "denied client must not complete derp handshake"
    );
}

#[tokio::test]
async fn derp_mesh_dial_out_relay() {
    // Two derp services meshed with each other; a client on A
    // reaches a client on B through the mesh forwarder.
    let mesh_psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let port_a = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let port_b = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut engines = Vec::new();
    for (name, port, peer_port) in [("a", port_a, port_b), ("b", port_b, port_a)] {
        let dir = temp_dir(&format!("derp-mesh-{name}"));
        let config_path = dir.join("derp.json");
        let config = format!(
            r#"{{
              "log": {{"disabled": true}},
              "outbounds": [{{"type": "direct", "tag": "direct"}}],
              "services": [
                {{"type": "derp", "tag": "derp", "listen": "127.0.0.1",
                  "listen_port": {port},
                  "config_path": {path:?}, "tls": {tls},
                  "mesh_psk": "{mesh_psk}",
                  "mesh_with": [{{"server": "127.0.0.1",
                                  "server_port": {peer_port},
                                  "tls": {{"enabled": true,
                                           "server_name": "localhost",
                                           "insecure": true}}}}]}}
              ]
            }}"#,
            path = config_path.to_string_lossy(),
            tls = tls_inbound_json()
        );
        let engine = Engine::new(option::parse(&config).unwrap());
        engine.start_services().await.unwrap();
        engines.push(engine);
    }
    let addr_a: SocketAddr = format!("127.0.0.1:{port_a}").parse().unwrap();
    let addr_b: SocketAddr = format!("127.0.0.1:{port_b}").parse().unwrap();
    let mut alice = DerpMockClient::connect(addr_a, [11u8; 32]).await;
    let mut bob = DerpMockClient::connect(addr_b, [22u8; 32]).await;
    // Mesh watch registration is async; retry the send until
    // the forwarder is registered on A.
    let mut payload = bob.public.to_vec();
    payload.extend_from_slice(b"mesh-packet");
    let mut received = None;
    for _ in 0..20 {
        DerpMockClient::write_frame(&mut alice.stream, 0x04, &payload).await;
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            DerpMockClient::read_frame(&mut bob.stream),
        )
        .await
        {
            Ok(frame) => {
                received = Some(frame);
                break;
            }
            Err(_) => continue,
        }
    }
    let (frame_type, payload) = received.expect("mesh packet never arrived");
    assert_eq!(frame_type, 0x05);
    assert_eq!(&payload[..32], &alice.public);
    assert_eq!(&payload[32..], b"mesh-packet");
}

#[tokio::test]
async fn derp_requires_tls_and_config_path() {
    for (service, needle) in [
        (
            r#"{"type":"derp","tag":"d","listen_port":0}"#,
            "TLS is required for DERP server",
        ),
        (
            &format!(
                r#"{{"type":"derp","tag":"d","listen_port":0,"tls":{}}}"#,
                tls_inbound_json()
            ),
            "missing config_path",
        ),
    ] {
        let config = format!(
            r#"{{"log":{{"disabled":true}},"outbounds":[{{"type":"direct","tag":"direct"}}],"services":[{service}]}}"#
        );
        let engine = Engine::new(option::parse(&config).unwrap());
        let err = engine.start_services().await.unwrap_err().to_string();
        assert!(err.contains(needle), "{err}");
    }
}

#[tokio::test]
async fn resolved_dns_listener_chain() {
    // hosts DNS server gives a deterministic answer.
    let config = r#"{
      "log": {"disabled": true},
      "dns": {
        "servers": [
          {"type": "hosts", "tag": "hosts",
           "predefined": {"example.test": ["192.0.2.55"]}}
        ],
        "final": "hosts"
      },
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "resolved", "tag": "resolved", "listen": "127.0.0.1", "listen_port": 0}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("resolved").unwrap();
    // DNS query over TCP (length-framed): example.test A.
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "test"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&query).await.unwrap();
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.unwrap();
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0u8; len];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response[..2], &[0x12, 0x34]);
    assert!(
        response.windows(4).any(|w| w == [192, 0, 2, 55]),
        "answer missing: {response:02x?}"
    );
}

#[tokio::test]
async fn api_grpc_web_chain() {
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"},
        {"type": "selector", "tag": "proxy", "outbounds": ["direct", "block"]}
      ],
      "services": [
        {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0,
         "secret": "s3cret"}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("api").unwrap();

    async fn grpc_web(
        addr: SocketAddr,
        path: &str,
        secret: Option<&str>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut head = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc-web+proto\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(secret) = secret {
            head.push_str(&format!("Authorization: Bearer {secret}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut chunk))
                .await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
            }
        }
        let pos = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .unwrap_or(raw.len());
        raw[pos..].to_vec()
    }

    // GetVersion with secret: Version{version=1, apiVersion=2}.
    let response = grpc_web(
        addr,
        "/daemon.StartedService/GetVersion",
        Some("s3cret"),
        &[],
    )
    .await;
    assert_eq!(response[0], 0x00);
    let len = u32::from_be_bytes(response[1..5].try_into().unwrap()) as usize;
    let message = &response[5..5 + len];
    assert_eq!(message[0], 0x0a); // field 1, wire 2
    assert!(String::from_utf8_lossy(message).contains(env!("CARGO_PKG_VERSION")));
    assert!(String::from_utf8_lossy(&response).contains("grpc-status: 0"));

    // Wrong secret -> grpc-status 16.
    let response = grpc_web(addr, "/daemon.StartedService/GetVersion", Some("nope"), &[]).await;
    assert!(
        String::from_utf8_lossy(&response).contains("grpc-status: 16"),
        "{response:?}"
    );

    // SelectOutbound proxy -> block, then clash mode status.
    // SelectOutboundRequest{groupTag=1, outboundTag=2}
    let mut payload = vec![0x0a, 5];
    payload.extend_from_slice(b"proxy");
    payload.extend_from_slice(&[0x12, 5]);
    payload.extend_from_slice(b"block");
    let response = grpc_web(
        addr,
        "/daemon.StartedService/SelectOutbound",
        Some("s3cret"),
        &payload,
    )
    .await;
    assert!(String::from_utf8_lossy(&response).contains("grpc-status: 0"));
    let groups = engine.groups_info();
    assert_eq!(
        groups
            .iter()
            .find(|g| g.tag == "proxy")
            .unwrap()
            .selected
            .as_deref(),
        Some("block")
    );

    // Streaming method -> Unimplemented (12), explicit.
    let response = grpc_web(
        addr,
        "/daemon.StartedService/SubscribeLog",
        Some("s3cret"),
        &[],
    )
    .await;
    assert!(String::from_utf8_lossy(&response).contains("grpc-status: 12"));
}

#[tokio::test]
async fn usbip_devlist_and_import() {
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "usbip-server", "tag": "usbip", "listen": "127.0.0.1", "listen_port": 0}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("usbip").unwrap();
    // OP_REQ_DEVLIST: version 0x0111, code 0x8005, status 0.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(&[0x01, 0x11, 0x80, 0x05, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [0x01, 0x11, 0x00, 0x05, 0, 0, 0, 0]);
    let mut count = [0u8; 4];
    stream.read_exact(&mut count).await.unwrap();
    let count = u32::from_be_bytes(count);
    // Each device: 312-byte info + interfaces*4. Drain exactly.
    for _ in 0..count {
        let mut device = vec![0u8; 312];
        stream.read_exact(&mut device).await.unwrap();
        let interfaces = device[311] as usize;
        let mut rest = vec![0u8; interfaces * 4];
        stream.read_exact(&mut rest).await.unwrap();
    }
    // OP_REQ_IMPORT -> DeviceError status 3 (URB unimplemented).
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = vec![0x01, 0x11, 0x80, 0x03, 0, 0, 0, 0];
    let mut bus_id = [0u8; 32];
    bus_id[..3].copy_from_slice(b"1-2");
    request.extend_from_slice(&bus_id);
    stream.write_all(&request).await.unwrap();
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [0x01, 0x11, 0x00, 0x03, 0, 0, 0, 3]);
}

#[tokio::test]
async fn ccm_ocm_credential_proxy_chain() {
    // Mock upstream records the proxied request.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    {
        let seen = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match tokio::time::timeout(
                            std::time::Duration::from_millis(500),
                            stream.read(&mut chunk),
                        )
                        .await
                        {
                            Ok(Ok(n)) if n > 0 => {
                                raw.extend_from_slice(&chunk[..n]);
                                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    seen.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&raw).into_owned());
                    let body = r#"{"ok":true}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
    }
    let dir = temp_dir("ccm");
    let ccm_cred = dir.join("claude.json");
    std::fs::write(
        &ccm_cred,
        r#"{"claudeAiOauth":{"accessToken":"oauth-token","refreshToken":"r","expiresAt":9999999999999}}"#,
    )
    .unwrap();
    let ocm_cred = dir.join("codex.json");
    std::fs::write(
        &ocm_cred,
        r#"{"tokens":{"access_token":"codex-token","refresh_token":"r","account_id":"acct-1"}}"#,
    )
    .unwrap();
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "ccm", "tag": "ccm", "listen": "127.0.0.1", "listen_port": 0,
              "credential_path": {ccm:?},
              "users": [{{"name": "alice", "token": "user-token"}}]}},
            {{"type": "ocm", "tag": "ocm", "listen": "127.0.0.1", "listen_port": 0,
              "credential_path": {ocm:?}}}
          ]
        }}"#,
        ccm = ccm_cred.to_string_lossy(),
        ocm = ocm_cred.to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.set_credential_proxy_upstream("ccm", &format!("http://{upstream_addr}"));
    engine.set_credential_proxy_upstream("ocm", &format!("http://{upstream_addr}"));
    engine.start_services().await.unwrap();
    let ccm = engine.service_addr("ccm").unwrap();
    let ocm = engine.service_addr("ocm").unwrap();

    // Auth failures with official messages.
    let (status, body) = http_json(ccm, "POST", "/v1/messages", None, Some("{}")).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"]["message"], "missing api key");
    let (status, body) = http_json(ccm, "POST", "/v1/messages", Some("wrong"), Some("{}")).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"]["message"], "invalid api key");
    let (status, _) = http_json(ccm, "GET", "/other", Some("user-token"), None).await;
    assert_eq!(status, 404);

    // Proxied ccm request injects OAuth token + anthropic-beta.
    let (status, text) = http_raw(
        ccm,
        "POST /v1/messages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer user-token\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert_eq!(status, 200, "{text}");
    assert!(text.contains(r#"{"ok":true}"#));
    // ocm strips /v1 prefix in OAuth mode, adds account header.
    let (status, _) = http_raw(
        ocm,
        "POST /v1/responses HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert_eq!(status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].starts_with("POST /v1/messages"), "{}", seen[0]);
    assert!(
        seen[0].contains("Authorization: Bearer oauth-token"),
        "{}",
        seen[0]
    );
    assert!(
        seen[0]
            .to_ascii_lowercase()
            .contains("anthropic-beta: oauth-2025-04-20"),
        "{}",
        seen[0]
    );
    assert!(seen[1].starts_with("POST /responses"), "{}", seen[1]);
    assert!(
        seen[1].contains("Authorization: Bearer codex-token"),
        "{}",
        seen[1]
    );
    assert!(
        seen[1].contains("ChatGPT-Account-Id: acct-1"),
        "{}",
        seen[1]
    );
}

#[tokio::test]
async fn oom_killer_validation_and_start() {
    // max < min rejected with official text.
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "oom-killer", "tag": "oom", "memory_limit": "1GB",
         "min_interval": "5s", "max_interval": "1s"}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    let err = engine.start_services().await.unwrap_err().to_string();
    assert!(
        err.contains("max_interval must be greater than or equal to min_interval"),
        "{err}"
    );
    // Generous limit starts and stays normal.
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "oom-killer", "tag": "oom", "memory_limit": "64GB",
         "min_interval": "100ms", "max_interval": "200ms"}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    assert_eq!(engine.oom_pressure(), 0);
}

/// Stored-method zip with a single top directory (GitHub
/// archive shape) for the dashboard download test.
fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for byte in data {
            crc ^= *byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[tokio::test]
async fn api_dashboard_download_and_serve() {
    let zip = make_zip(&[
        ("sing-box-dashboard-gh-pages/index.html", b"<h1>dash</h1>"),
        ("sing-box-dashboard-gh-pages/app.js", b"console.log(1)"),
    ]);
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = server.accept().await {
            let zip = zip.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&chunk[..n]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    zip.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&zip).await;
            });
        }
    });
    let dir = temp_dir("dashboard");
    let dashboard_path = dir.join("ui");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0,
              "dashboard": {{"enabled": true, "path": {path:?},
                             "download_url": "http://{server_addr}/ui.zip",
                             "update_interval": "1h"}}}}
          ]
        }}"#,
        path = dashboard_path.to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("api").unwrap();
    // Download is async; poll the dashboard route.
    let mut body = String::new();
    for _ in 0..40 {
        let (status, text) = http_raw(
            addr,
            "GET /dashboard/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        if status == 200 {
            body = text;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(body.contains("<h1>dash</h1>"), "{body}");
    assert_eq!(
        std::fs::read_to_string(dashboard_path.join(".etag")).unwrap(),
        "\"v1\""
    );
    assert!(dashboard_path.join("app.js").exists());
    // Root redirects to /dashboard/.
    let (status, text) = http_raw(
        addr,
        "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 302);
    assert!(text.contains("Location: /dashboard/"), "{text}");
}

#[tokio::test]
async fn v2ray_api_stats_grpc() {
    let echo = echo_server().await;
    let config = r#"{
      "log": {"disabled": true},
      "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "experimental": {
        "v2ray_api": {"listen": "127.0.0.1:0", "stats": {"enabled": true}}
      }
    }"#;
    let engine = Arc::new(Engine::new(option::parse(config).unwrap()));
    engine.start_services().await.unwrap();
    let addrs = engine.start_all_inbounds().await.unwrap();
    let mixed = addrs["in"];
    let api = engine.service_addr("v2ray_api").unwrap();
    // Traffic through mixed -> direct -> echo.
    let mut stream = TcpStream::connect(mixed).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut buf = [0u8; 2];
    stream.read_exact(&mut buf).await.unwrap();
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);
    stream.write_all(b"hello-v2ray-stats").await.unwrap();
    let mut echoed = [0u8; 17];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello-v2ray-stats");
    drop(stream);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // gRPC QueryStats over h2c.
    let tcp = TcpStream::connect(api).await.unwrap();
    let (mut send_request, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    fn proto_string(field: u8, value: &str) -> Vec<u8> {
        let mut out = vec![(field << 3) | 2, value.len() as u8];
        out.extend_from_slice(value.as_bytes());
        out
    }
    let message = proto_string(1, "traffic");
    let mut frame = vec![0u8];
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://localhost/v2ray.core.app.stats.command.StatsService/QueryStats")
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (response, mut send_stream) = send_request.send_request(request, false).unwrap();
    send_stream
        .send_data(bytes::Bytes::from(frame), true)
        .unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        raw.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("inbound>>>in>>>traffic>>>uplink"), "{text:?}");
    assert!(
        text.contains("outbound>>>direct>>>traffic>>>downlink"),
        "{text:?}"
    );
    // Value 17 appears as varint in stat messages.
    assert!(raw.contains(&17), "{raw:?}");
    let trailers = body.trailers().await.unwrap().unwrap();
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
}

#[tokio::test]
async fn api_native_grpc_h2() {
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0,
         "secret": "s3cret"}
      ]
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("api").unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut send_request, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://localhost/daemon.StartedService/GetVersion")
        .header("content-type", "application/grpc")
        .header("authorization", "Bearer s3cret")
        .body(())
        .unwrap();
    let (response, mut send_stream) = send_request.send_request(request, false).unwrap();
    send_stream
        .send_data(bytes::Bytes::from(vec![0u8, 0, 0, 0, 0]), true)
        .unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        raw.extend_from_slice(&chunk);
    }
    assert!(
        String::from_utf8_lossy(&raw).contains(env!("CARGO_PKG_VERSION")),
        "{raw:?}"
    );
    let trailers = body.trailers().await.unwrap().unwrap();
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
}
