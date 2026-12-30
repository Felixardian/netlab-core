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
    assert!(
        stats["users"][0].get("uPSK").is_none(),
        "uPSK is omitempty in stats"
    );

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
        rustls::crypto::aws_lc_rs::default_provider()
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

// ---- mock D-Bus system bus for the resolved test ----

fn dbus_test_message(
    message_type: u8,
    serial: u32,
    fields: &[(u8, &str, &str)],
    signature: &str,
    body: &[u8],
) -> Vec<u8> {
    // fields: (code, signature "s"/"o"/"u", value); "u" value is
    // the decimal reply serial.
    let mut header = Vec::new();
    for (code, field_sig, value) in fields {
        while (16 + header.len()) % 8 != 0 {
            header.push(0);
        }
        // struct starts after array length; approximate with
        // explicit padding handled by caller layout below.
        header.push(*code);
        header.push(1);
        header.extend_from_slice(field_sig.as_bytes());
        header.push(0);
        match *field_sig {
            "u" => {
                while (16 + header.len()) % 4 != 0 {
                    header.push(0);
                }
                header.extend_from_slice(&value.parse::<u32>().unwrap().to_le_bytes());
            }
            _ => {
                while (16 + header.len()) % 4 != 0 {
                    header.push(0);
                }
                header.extend_from_slice(&(value.len() as u32).to_le_bytes());
                header.extend_from_slice(value.as_bytes());
                header.push(0);
            }
        }
    }
    if !signature.is_empty() {
        while (16 + header.len()) % 8 != 0 {
            header.push(0);
        }
        header.push(8);
        header.push(1);
        header.extend_from_slice(b"g");
        header.push(0);
        header.push(signature.len() as u8);
        header.extend_from_slice(signature.as_bytes());
        header.push(0);
    }
    let mut out = vec![b'l', message_type, 0, 1];
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out.extend_from_slice(body);
    out
}

async fn dbus_test_read_message(
    stream: &mut tokio::net::UnixStream,
    buffered: &mut Vec<u8>,
) -> Vec<u8> {
    loop {
        if buffered.len() >= 16 {
            let body_len = u32::from_le_bytes(buffered[4..8].try_into().unwrap()) as usize;
            let header_len = u32::from_le_bytes(buffered[12..16].try_into().unwrap()) as usize;
            let body_start = (16 + header_len).div_ceil(8) * 8;
            if buffered.len() >= body_start + body_len {
                return buffered.drain(..body_start + body_len).collect();
            }
        }
        let mut chunk = [0u8; 8192];
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "dbus mock: connection closed");
        buffered.extend_from_slice(&chunk[..n]);
    }
}

async fn dbus_test_auth(stream: &mut tokio::net::UnixStream) -> Vec<u8> {
    // Read AUTH line, reply OK, read BEGIN; return any bytes
    // read past the BEGIN line (the peer may pipeline its
    // first message).
    let mut buffered = Vec::new();
    let mut chunk = [0u8; 1024];
    let auth_end = loop {
        if let Some(pos) = buffered.windows(2).position(|w| w == b"\r\n") {
            break pos + 2;
        }
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        buffered.extend_from_slice(&chunk[..n]);
    };
    buffered.drain(..auth_end);
    stream
        .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
        .await
        .unwrap();
    let begin_end = loop {
        if let Some(pos) = buffered.windows(2).position(|w| w == b"\r\n") {
            break pos + 2;
        }
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        buffered.extend_from_slice(&chunk[..n]);
    };
    assert!(String::from_utf8_lossy(&buffered[..begin_end]).contains("BEGIN"));
    buffered.drain(..begin_end);
    buffered
}

/// Mock system bus: engine connection (Hello/RequestName,
/// then forwarded calls), one client connection whose
/// ResolveHostname call is forwarded to the engine and whose
/// reply is forwarded back.
fn spawn_mock_system_bus(path: std::path::PathBuf) {
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        // Engine connection.
        let (mut engine_stream, _) = listener.accept().await.unwrap();
        let mut buffered = dbus_test_auth(&mut engine_stream).await;
        // Hello -> ":1.0"
        let hello = dbus_test_read_message(&mut engine_stream, &mut buffered).await;
        let serial = u32::from_le_bytes(hello[8..12].try_into().unwrap());
        let mut body = Vec::new();
        body.extend_from_slice(&4u32.to_le_bytes());
        body.extend_from_slice(b":1.0\0");
        let reply = dbus_test_message(
            2,
            100,
            &[(5, "u", &serial.to_string()), (6, "s", ":1.0")],
            "s",
            &body,
        );
        engine_stream.write_all(&reply).await.unwrap();
        // RequestName -> 1 (primary owner)
        let request = dbus_test_read_message(&mut engine_stream, &mut buffered).await;
        let serial = u32::from_le_bytes(request[8..12].try_into().unwrap());
        let reply = dbus_test_message(
            2,
            101,
            &[(5, "u", &serial.to_string()), (6, "s", ":1.0")],
            "u",
            &1u32.to_le_bytes(),
        );
        engine_stream.write_all(&reply).await.unwrap();
        // Client connection.
        let (mut client_stream, _) = listener.accept().await.unwrap();
        let mut client_buffered = dbus_test_auth(&mut client_stream).await;
        let call = dbus_test_read_message(&mut client_stream, &mut client_buffered).await;
        engine_stream.write_all(&call).await.unwrap();
        let reply = dbus_test_read_message(&mut engine_stream, &mut buffered).await;
        client_stream.write_all(&reply).await.unwrap();
        // Hold connections open.
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });
}

#[tokio::test]
async fn resolved_dns_listener_chain() {
    // hosts DNS server gives a deterministic answer.
    // Batch106: explicit listen_port 0 takes the resolved
    // default (53), so allocate an ephemeral port explicitly.
    let free_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = format!(
        r#"{{
      "log": {{"disabled": true}},
      "dns": {{
        "servers": [
          {{"type": "hosts", "tag": "hosts",
           "predefined": {{"example.test": ["192.0.2.55"]}}}}
        ],
        "final": "hosts"
      }},
      "outbounds": [{{"type": "direct", "tag": "direct"}}],
      "services": [
        {{"type": "resolved", "tag": "resolved", "listen": "127.0.0.1", "listen_port": {free_port}}}
      ]
    }}"#
    );
    let config = config.as_str();
    // Mock system bus for the resolve1 registration (the real
    // one would reject owning org.freedesktop.resolve1).
    let bus_dir = temp_dir("resolved-bus");
    let bus_path = bus_dir.join("system_bus_socket");
    spawn_mock_system_bus(bus_path.clone());
    std::env::set_var(
        "DBUS_SYSTEM_BUS_ADDRESS",
        format!("unix:path={}", bus_path.to_string_lossy()),
    );
    let engine = Engine::new(option::parse(config).unwrap());
    tokio::time::timeout(std::time::Duration::from_secs(10), engine.start_services())
        .await
        .expect("resolved start timeout")
        .unwrap();
    std::env::remove_var("DBUS_SYSTEM_BUS_ADDRESS");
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

    // ResolveHostname over the mock system bus -> engine
    // resolve1 Manager -> hosts DNS answer.
    let mut client = tokio::net::UnixStream::connect(&bus_path).await.unwrap();
    client.write_all(b"\0AUTH EXTERNAL 30\r\n").await.unwrap();
    let mut auth_reply = [0u8; 64];
    let n = client.read(&mut auth_reply).await.unwrap();
    assert!(String::from_utf8_lossy(&auth_reply[..n]).starts_with("OK "));
    client.write_all(b"BEGIN\r\n").await.unwrap();
    // Body: i=0, s="example.test", i=2 (AF_INET), t=0.
    // Alignment is relative to the message start; the header
    // built by dbus_test_message pads the body to 8, and the
    // first i32 needs 4-alignment (satisfied), string 4,
    // i32 4, u64 8.
    let mut body = Vec::new();
    body.extend_from_slice(&0i32.to_le_bytes());
    body.extend_from_slice(&12u32.to_le_bytes());
    body.extend_from_slice(b"example.test\0");
    while body.len() % 4 != 0 {
        body.push(0);
    }
    body.extend_from_slice(&2i32.to_le_bytes());
    while body.len() % 8 != 0 {
        body.push(0);
    }
    body.extend_from_slice(&0u64.to_le_bytes());
    let call = dbus_test_message(
        1,
        7,
        &[
            (1, "o", "/org/freedesktop/resolve1"),
            (2, "s", "org.freedesktop.resolve1.Manager"),
            (3, "s", "ResolveHostname"),
            (6, "s", "org.freedesktop.resolve1"),
            (7, "s", ":1.1"),
        ],
        "isit",
        &body,
    );
    client.write_all(&call).await.unwrap();
    let mut buffered = Vec::new();
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        dbus_test_read_message(&mut client, &mut buffered),
    )
    .await
    .unwrap();
    assert_eq!(reply[1], 2, "expected method return: {reply:02x?}");
    assert!(
        reply.windows(4).any(|w| w == [192, 0, 2, 55]),
        "resolve1 answer missing: {reply:02x?}"
    );
    assert!(String::from_utf8_lossy(&reply).contains("example.test."));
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
        r#"{"tokens":{"access_token":"codex-token","refresh_token":"r","account_id":"acct-1"},"last_refresh":"2999-01-01T00:00:00Z"}"#,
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
        "v2ray_api": {"listen": "127.0.0.1:0", "stats": {"enabled": true, "inbounds": ["in"], "outbounds": ["direct"]}}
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
    // QueryStats patterns is field 3 (field 1 pattern is deprecated/ignored upstream).
    let message = proto_string(3, "traffic");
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

/// Read until `predicate` matches the accumulated bytes or
/// the timeout expires; returns what was read.
async fn read_until(
    stream: &mut TcpStream,
    timeout: std::time::Duration,
    predicate: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + timeout;
    while !predicate(&raw) {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    raw
}

/// Decode an HTTP/1.1 chunked body (after the head).
fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(raw.len());
    let mut rest = &raw[head_end..];
    let mut out = Vec::new();
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..line_end]).trim(), 16)
            .unwrap_or(0);
        if size == 0 || rest.len() < line_end + 2 + size {
            break;
        }
        out.extend_from_slice(&rest[line_end + 2..line_end + 2 + size]);
        rest = &rest[line_end + 2 + size + 2.min(rest.len() - (line_end + 2 + size))..];
    }
    out
}

/// Split gRPC-Web frames into (trailer, payload) pairs.
fn grpc_frames(body: &[u8]) -> Vec<(bool, Vec<u8>)> {
    let mut frames = Vec::new();
    let mut rest = body;
    while rest.len() >= 5 {
        let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
        if rest.len() < 5 + len {
            break;
        }
        frames.push((rest[0] & 0x80 != 0, rest[5..5 + len].to_vec()));
        rest = &rest[5 + len..];
    }
    frames
}

fn ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    let mut out = vec![0x80 | opcode];
    if payload.len() < 126 {
        out.push(0x80 | payload.len() as u8);
    } else {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

/// Read one unmasked server websocket frame payload.
async fn ws_read_server_frame(
    stream: &mut TcpStream,
    buffered: &mut Vec<u8>,
) -> Option<(u8, Vec<u8>)> {
    async fn fill(stream: &mut TcpStream, buffered: &mut Vec<u8>, count: usize) -> bool {
        let mut chunk = [0u8; 8192];
        while buffered.len() < count {
            match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut chunk))
                .await
            {
                Ok(Ok(n)) if n > 0 => buffered.extend_from_slice(&chunk[..n]),
                _ => return false,
            }
        }
        true
    }
    if !fill(stream, buffered, 2).await {
        return None;
    }
    let opcode = buffered[0] & 0x0f;
    let mut length = (buffered[1] & 0x7f) as usize;
    let mut header_len = 2;
    if length == 126 {
        if !fill(stream, buffered, 4).await {
            return None;
        }
        length = u16::from_be_bytes([buffered[2], buffered[3]]) as usize;
        header_len = 4;
    } else if length == 127 {
        if !fill(stream, buffered, 10).await {
            return None;
        }
        length = u64::from_be_bytes(buffered[2..10].try_into().unwrap()) as usize;
        header_len = 10;
    }
    if !fill(stream, buffered, header_len + length).await {
        return None;
    }
    let payload = buffered[header_len..header_len + length].to_vec();
    buffered.drain(..header_len + length);
    Some((opcode, payload))
}

#[tokio::test]
async fn api_streaming_and_websocket_bridge() {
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

    async fn grpc_web_stream(addr: SocketAddr, path: &str, payload: &[u8]) -> TcpStream {
        let mut body = vec![0u8];
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/grpc-web+proto\r\n\
             Authorization: Bearer s3cret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        stream
    }

    // SubscribeGroups: chunked stream, first message lists the
    // selector group with its members.
    let mut stream = grpc_web_stream(addr, "/daemon.StartedService/SubscribeGroups", &[]).await;
    let raw = read_until(&mut stream, std::time::Duration::from_secs(3), |raw| {
        String::from_utf8_lossy(raw).contains("proxy")
    })
    .await;
    assert!(
        String::from_utf8_lossy(&raw).contains("Transfer-Encoding: chunked"),
        "{}",
        String::from_utf8_lossy(&raw)
    );
    let frames = grpc_frames(&decode_chunked(&raw));
    assert!(!frames.is_empty() && !frames[0].0, "{frames:?}");
    let groups = String::from_utf8_lossy(&frames[0].1).into_owned();
    assert!(
        groups.contains("proxy") && groups.contains("selector"),
        "{groups}"
    );
    assert!(
        groups.contains("direct") && groups.contains("block"),
        "{groups}"
    );
    drop(stream);

    // SubscribeStatus with 100ms interval: at least two
    // messages arrive on the open stream.
    let mut payload = vec![0x08]; // field 1 varint
    let mut nanos = 100_000_000u64;
    loop {
        let byte = (nanos & 0x7f) as u8;
        nanos >>= 7;
        if nanos == 0 {
            payload.push(byte);
            break;
        }
        payload.push(byte | 0x80);
    }
    let mut stream =
        grpc_web_stream(addr, "/daemon.StartedService/SubscribeStatus", &payload).await;
    let raw = read_until(&mut stream, std::time::Duration::from_secs(3), |raw| {
        grpc_frames(&decode_chunked(raw))
            .iter()
            .filter(|(trailer, _)| !trailer)
            .count()
            >= 2
    })
    .await;
    let frames = grpc_frames(&decode_chunked(&raw));
    assert!(
        frames.iter().filter(|(trailer, _)| !trailer).count() >= 2,
        "{frames:?}"
    );
    drop(stream);

    // SubscribeLog: initial reset message.
    let mut stream = grpc_web_stream(addr, "/daemon.StartedService/SubscribeLog", &[]).await;
    let raw = read_until(&mut stream, std::time::Duration::from_secs(3), |raw| {
        !grpc_frames(&decode_chunked(raw)).is_empty()
    })
    .await;
    let frames = grpc_frames(&decode_chunked(&raw));
    assert!(!frames.is_empty(), "no log frame");
    // Log.reset is field 2 bool: 0x10 0x01 somewhere in payload.
    assert!(
        frames[0].1.windows(2).any(|w| w == [0x10, 0x01]),
        "{:?}",
        frames[0].1
    );
    drop(stream);

    // Websocket bridge: grpc-websockets subprotocol,
    // SubscribeClashMode.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET /daemon.StartedService/SubscribeClashMode HTTP/1.1\r\nHost: x\r\n\
              Upgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Protocol: grpc-websockets\r\n\r\n",
        )
        .await
        .unwrap();
    let raw = read_until(&mut stream, std::time::Duration::from_secs(3), |raw| {
        raw.windows(4).any(|w| w == b"\r\n\r\n")
    })
    .await;
    let head = String::from_utf8_lossy(&raw).into_owned();
    assert!(head.contains("101"), "{head}");
    assert!(head.contains("grpc-websockets"), "{head}");
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let mut buffered = raw[head_end..].to_vec();
    // Metadata, body (empty gRPC frame), half-close.
    stream
        .write_all(&ws_client_frame(
            2,
            b"Authorization: Bearer s3cret\r\nContent-Type: application/grpc-web+proto\r\n",
        ))
        .await
        .unwrap();
    stream
        .write_all(&ws_client_frame(2, &[0, 0, 0, 0, 0, 0]))
        .await
        .unwrap();
    stream.write_all(&ws_client_frame(2, &[1])).await.unwrap();
    // Header metadata frame, then a ClashMode data frame.
    let (opcode, header_frame) = ws_read_server_frame(&mut stream, &mut buffered)
        .await
        .unwrap();
    assert_eq!(opcode, 2);
    assert_eq!(header_frame[0], 0x80, "metadata frame flag");
    let (opcode, data_frame) = ws_read_server_frame(&mut stream, &mut buffered)
        .await
        .unwrap();
    assert_eq!(opcode, 2);
    assert_eq!(data_frame[0], 0x00, "data frame flag");
    let mode_payload = &data_frame[5..];
    // ClashMode.mode is field 3: tag 0x1a, then the mode name.
    assert_eq!(mode_payload[0], 0x1a, "{mode_payload:?}");
    assert!(!mode_payload[2..].is_empty(), "{mode_payload:?}");
    drop(stream);
}

#[tokio::test]
async fn ccm_ocm_usage_accounting_and_ocm_websocket() {
    let reset_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 604_800;
    // Mock upstream: ccm messages JSON, ocm responses SSE,
    // ocm websocket upgrade + response.completed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 8192];
                let head_end = loop {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                let lower = head.to_ascii_lowercase();
                if lower.contains("upgrade: websocket") {
                    let response = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                         Connection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\
                         x-codex-active-limit: codex\r\n\
                         x-codex-secondary-window-minutes: 10080\r\n\
                         x-codex-secondary-reset-at: {reset_at}\r\n\r\n"
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                    // Read the client's response.create frame.
                    let mut buffered = raw[head_end..].to_vec();
                    let _ = ws_read_server_frame(&mut stream, &mut buffered).await;
                    let event = r#"{"type":"response.completed","response":{"model":"gpt-5.2","service_tier":"default","usage":{"input_tokens":100,"output_tokens":10,"input_tokens_details":{"cached_tokens":0}}}}"#;
                    let mut frame = vec![0x81u8];
                    if event.len() < 126 {
                        frame.push(event.len() as u8);
                    } else {
                        frame.push(126);
                        frame.extend_from_slice(&(event.len() as u16).to_be_bytes());
                    }
                    frame.extend_from_slice(event.as_bytes());
                    let _ = stream.write_all(&frame).await;
                    let _ = stream.flush().await;
                    // Keep open until the client goes away.
                    let mut sink = [0u8; 4096];
                    loop {
                        match stream.read(&mut sink).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                    return;
                }
                // Drain request body by content-length.
                let content_length: usize = lower
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = raw[head_end..].to_vec();
                while body.len() < content_length {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&chunk[..n]),
                    }
                }
                let response = if head.starts_with("POST /v1/messages") {
                    let body = r#"{"id":"msg_1","type":"message","model":"claude-sonnet-4-5","usage":{"input_tokens":1000,"output_tokens":500,"cache_read_input_tokens":100,"cache_creation_input_tokens":50,"cache_creation":{"ephemeral_5m_input_tokens":50,"ephemeral_1h_input_tokens":0}}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         anthropic-ratelimit-unified-7d-reset: {reset_at}\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5.2\",\"service_tier\":\"default\",\"usage\":{\"input_tokens\":2000,\"output_tokens\":300,\"input_tokens_details\":{\"cached_tokens\":500}}}}\n\ndata: [DONE]\n\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                         x-codex-active-limit: codex\r\n\
                         x-codex-secondary-window-minutes: 10080\r\n\
                         x-codex-secondary-reset-at: {reset_at}\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });
    let dir = temp_dir("usage");
    let ccm_cred = dir.join("claude.json");
    std::fs::write(
        &ccm_cred,
        r#"{"claudeAiOauth":{"accessToken":"oauth-token","refreshToken":"r","expiresAt":9999999999999}}"#,
    )
    .unwrap();
    let ocm_cred = dir.join("codex.json");
    std::fs::write(
        &ocm_cred,
        r#"{"tokens":{"access_token":"codex-token","refresh_token":"r","account_id":"acct-1"},"last_refresh":"2999-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    let ccm_usages = dir.join("ccm-usages.json");
    let ocm_usages = dir.join("ocm-usages.json");
    // Separate ocm instance for the websocket leg: usage
    // saves throttle to one per minute after the first, so a
    // shared file would not show the second request promptly
    // (official scheduleSave semantics).
    let ocm_ws_usages = dir.join("ocm-ws-usages.json");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "ccm", "tag": "ccm", "listen": "127.0.0.1", "listen_port": 0,
              "credential_path": {ccm:?}, "usages_path": {ccm_usages:?},
              "users": [{{"name": "alice", "token": "user-token"}}]}},
            {{"type": "ocm", "tag": "ocm", "listen": "127.0.0.1", "listen_port": 0,
              "credential_path": {ocm:?}, "usages_path": {ocm_usages:?},
              "users": [{{"name": "alice", "token": "user-token"}}]}},
            {{"type": "ocm", "tag": "ocm-ws", "listen": "127.0.0.1", "listen_port": 0,
              "credential_path": {ocm:?}, "usages_path": {ocm_ws_usages:?},
              "users": [{{"name": "alice", "token": "user-token"}}]}}
          ]
        }}"#,
        ccm = ccm_cred.to_string_lossy(),
        ocm = ocm_cred.to_string_lossy(),
        ccm_usages = ccm_usages.to_string_lossy(),
        ocm_usages = ocm_usages.to_string_lossy(),
        ocm_ws_usages = ocm_ws_usages.to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.set_credential_proxy_upstream("ccm", &format!("http://{upstream_addr}"));
    engine.set_credential_proxy_upstream("ocm", &format!("http://{upstream_addr}"));
    engine.set_credential_proxy_upstream("ocm-ws", &format!("http://{upstream_addr}"));
    engine.start_services().await.unwrap();
    let ccm = engine.service_addr("ccm").unwrap();
    let ocm = engine.service_addr("ocm").unwrap();
    let ocm_ws = engine.service_addr("ocm-ws").unwrap();

    let body = r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"hello"}]}"#;
    let request = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer user-token\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, text) = http_raw(ccm, &request).await;
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("msg_1"), "{text}");

    let body = r#"{"model":"gpt-5.2","input":"hi"}"#;
    let request = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer user-token\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, text) = http_raw(ocm, &request).await;
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("response.completed"), "{text}");

    // ocm websocket relay.
    let mut stream = TcpStream::connect(ocm_ws).await.unwrap();
    stream
        .write_all(
            b"GET /v1/responses HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer user-token\r\n\
              Upgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let raw = read_until(&mut stream, std::time::Duration::from_secs(3), |raw| {
        raw.windows(4).any(|w| w == b"\r\n\r\n")
    })
    .await;
    let head = String::from_utf8_lossy(&raw).into_owned();
    assert!(head.contains("101"), "{head}");
    // Forwardable upstream headers reach the client.
    assert!(
        head.to_ascii_lowercase().contains("x-codex-active-limit"),
        "{head}"
    );
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let mut buffered = raw[head_end..].to_vec();
    stream
        .write_all(&ws_client_frame(
            1,
            br#"{"type":"response.create","model":"gpt-5.2"}"#,
        ))
        .await
        .unwrap();
    let (opcode, payload) = ws_read_server_frame(&mut stream, &mut buffered)
        .await
        .unwrap();
    assert_eq!(opcode, 1);
    assert!(
        String::from_utf8_lossy(&payload).contains("response.completed"),
        "{}",
        String::from_utf8_lossy(&payload)
    );
    drop(stream);

    // Usage files: first save is immediate; poll briefly.
    async fn read_usage(path: &std::path::Path) -> serde_json::Value {
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                    if value["combinations"][0]["total"]["request_count"]
                        .as_i64()
                        .unwrap_or(0)
                        >= 1
                    {
                        return value;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("usage file {path:?} never appeared");
    }
    let ccm_usage = read_usage(&ccm_usages).await;
    let combination = &ccm_usage["combinations"][0];
    assert_eq!(combination["model"], "claude-sonnet-4-5");
    assert_eq!(combination["context_window"], 200_000);
    assert_eq!(
        combination["week_start_unix"].as_i64().unwrap(),
        reset_at as i64 - 604_800
    );
    assert_eq!(combination["total"]["request_count"], 1);
    assert_eq!(combination["total"]["messages_count"], 2);
    assert_eq!(combination["total"]["input_tokens"], 1000);
    assert_eq!(combination["total"]["output_tokens"], 500);
    assert_eq!(combination["by_user"]["alice"]["input_tokens"], 1000);
    // (1000*3 + 500*15 + 100*0.3 + 50*3.75) / 1e6 = 0.0107 -> 0.01
    assert_eq!(combination["total"]["cost_usd"].as_f64().unwrap(), 0.01);
    assert_eq!(ccm_usage["costs"]["total_usd"].as_f64().unwrap(), 0.01);

    // ocm HTTP SSE accounting.
    let ocm_usage = read_usage(&ocm_usages).await;
    let combination = &ocm_usage["combinations"][0];
    assert_eq!(combination["model"], "gpt-5.2");
    assert_eq!(combination["service_tier"], "default");
    assert_eq!(combination["context_window"], 272_000);
    assert_eq!(
        combination["week_start_unix"].as_i64().unwrap(),
        reset_at as i64 - 604_800
    );
    assert_eq!(combination["total"]["request_count"], 1, "{ocm_usage}");
    assert_eq!(combination["total"]["input_tokens"], 2000);
    assert_eq!(combination["total"]["output_tokens"], 300);
    assert_eq!(combination["total"]["cached_tokens"], 500);
    assert_eq!(combination["by_user"]["alice"]["request_count"], 1);
    // ocm websocket accounting (response.completed).
    let ocm_ws_usage = read_usage(&ocm_ws_usages).await;
    let combination = &ocm_ws_usage["combinations"][0];
    assert_eq!(combination["model"], "gpt-5.2");
    assert_eq!(combination["total"]["request_count"], 1, "{ocm_ws_usage}");
    assert_eq!(combination["total"]["input_tokens"], 100);
    assert_eq!(combination["total"]["output_tokens"], 10);
    assert_eq!(combination["by_user"]["alice"]["request_count"], 1);
}

/// B-S1: adapter/service/manager.go Create rejects a
/// duplicate service tag ("duplicate service tag: <tag>").
/// Empty tags default to the index first, so an explicit
/// "1" collides with a following untagged service.
#[test]
fn duplicate_service_tag_rejected() {
    let err = option::parse(
        r#"{"services":[
             {"type":"api","tag":"api","listen":"127.0.0.1","listen_port":0},
             {"type":"api","tag":"api","listen":"127.0.0.1","listen_port":0}
           ],
           "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("duplicate service tag: api"),
        "{err}"
    );
    let err = option::parse(
        r#"{"services":[
             {"type":"api","tag":"1","listen":"127.0.0.1","listen_port":0},
             {"type":"api","listen":"127.0.0.1","listen_port":0}
           ],
           "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("duplicate service tag: 1"),
        "{err}"
    );
}
