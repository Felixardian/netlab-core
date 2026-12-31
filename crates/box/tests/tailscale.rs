//! Tailscale endpoint through the tsnet sidecar ABI with the
//! stdlib mock sidecar (`crates/endpoint/tsnet-go/mock`): direct
//! host dial/listen instead of a tailnet. This proves host
//! loading, config mapping, loopback proxying, DNS transport
//! selection and certificate provider fetching — not real
//! tailnet interop (needs a real auth key / control server).
//!
//! Run: build the mock (see crates/endpoint/tsnet-go/README.md),
//! then SING_BOX_TSNET_LIB=/path/libsbtsnet-mock.so \
//!   cargo test -p sing-box-box --test tailscale -- --ignored

use singbox::Engine;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn mock_gate() {
    assert!(
        std::env::var_os("SING_BOX_TSNET_LIB").is_some(),
        "SING_BOX_TSNET_LIB must point at the mock sidecar library"
    );
}

async fn spawn_tcp_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
#[ignore = "needs mock sidecar: SING_BOX_TSNET_LIB=<libsbtsnet-mock.so>"]
async fn tailscale_mock_endpoint_dns_and_cert() {
    mock_gate();
    let echo_port = spawn_tcp_echo().await;
    let config = r#"{
          "log": {"disabled": true},
          "dns": {
            "servers": [
              {"type": "tailscale", "tag": "ts-dns", "endpoint": "ts",
                "accept_search_domain": true}
            ],
            "final": "ts-dns"
          },
          "certificate_providers": [
            {"type": "tailscale", "tag": "ts-cert", "endpoint": "ts"}
          ],
          "inbounds": [
            {"type": "mixed", "tag": "mixed-in",
              "listen": "127.0.0.1", "listen_port": 0}
          ],
          "endpoints": [
            {"type": "tailscale", "tag": "ts", "hostname": "mock",
              "state_directory": "/tmp/sb-tsnet-mock-state"}
          ],
          "outbounds": [{"type": "direct", "tag": "direct"}],
          "route": {"final": "ts"}
        }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    engine.start_endpoints().await.unwrap();
    let addrs = engine.start_inbounds().await.unwrap();
    let mixed = addrs["mixed-in"];

    // TCP through the endpoint (mock dials directly).
    let mut stream = TcpStream::connect(mixed).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&echo_port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "socks connect failed: {reply:?}");
    stream.write_all(b"hello tailnet").await.unwrap();
    let mut echoed = [0u8; 13];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello tailnet");
    drop(stream);

    // MagicDNS name through the tailscale DNS server: the
    // mock answers 100.64.0.99.
    let response = engine
        .dns_exchange(&dns::Message::query(0x1234, "mock.ts.net", 1), "test")
        .await
        .unwrap();
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.ip() == Some("100.64.0.99".parse().unwrap())),
        "mock magicdns answer missing: {response:?}"
    );
    // Single-label search-domain expansion: mock -> mock.ts.net.
    let response = engine
        .dns_exchange(&dns::Message::query(0x1235, "mock", 1), "test")
        .await
        .unwrap();
    assert!(
        response
            .answers
            .iter()
            .any(|record| record.ip() == Some("100.64.0.99".parse().unwrap())),
        "search-domain answer missing: {response:?}"
    );
    assert_eq!(response.questions[0].name, "mock");
    // No route + accept_default_resolvers off: explicit error,
    // never silently forwarded.
    let err = engine
        .dns_exchange(&dns::Message::query(0x1236, "example.com", 1), "test")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("accept_default_resolvers"), "{err}");

    // Certificate provider fetched the mock pair for
    // mock.ts.net; SNI is required and must match.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let provider = loop {
        if let Some(provider) = tls::cert_provider::lookup("ts-cert") {
            if provider.resolve(Some("mock.ts.net"), &[]).is_some() {
                break provider;
            }
        }
        assert!(std::time::Instant::now() < deadline, "cert not fetched");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(provider.resolve(None, &[]).is_none());
    assert!(provider.resolve(Some("other.ts.net"), &[]).is_none());
}

// ---- daemon api bidi streams + derp admission (mock) ----

fn proto_string(field: u8, value: &str) -> Vec<u8> {
    let mut out = vec![field << 3 | 2, value.len() as u8];
    out.extend_from_slice(value.as_bytes());
    out
}

fn proto_message(field: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![field << 3 | 2];
    // varint length (payloads here stay < 128 bytes except
    // file chunks, handled by the loop)
    let mut len = payload.len();
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(payload);
    out
}

fn grpc_frame(payload: &[u8]) -> bytes::Bytes {
    let mut out = vec![0u8];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    bytes::Bytes::from(out)
}

/// One bidi gRPC call over native h2: sends `messages`,
/// half-closes, collects response payloads + grpc-status.
async fn grpc_bidi(
    addr: std::net::SocketAddr,
    method: &str,
    messages: Vec<Vec<u8>>,
) -> (Vec<Vec<u8>>, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut send_request, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://localhost/daemon.StartedService/{method}"))
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let (response, mut send_stream) = send_request.send_request(request, false).unwrap();
    for (index, message) in messages.iter().enumerate() {
        send_stream
            .send_data(grpc_frame(message), index + 1 == messages.len())
            .unwrap();
    }
    let response = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .unwrap()
        .unwrap();
    let mut body = response.into_body();
    let mut raw = Vec::new();
    while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_secs(10), body.data()).await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        raw.extend_from_slice(&chunk);
    }
    let trailers = body.trailers().await.unwrap().unwrap();
    let status = trailers
        .get("grpc-status")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let mut payloads = Vec::new();
    let mut rest = raw.as_slice();
    while rest.len() >= 5 {
        let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
        if rest.len() < 5 + len {
            break;
        }
        payloads.push(rest[5..5 + len].to_vec());
        rest = &rest[5 + len..];
    }
    (payloads, status)
}

#[tokio::test]
#[ignore = "needs mock sidecar: SING_BOX_TSNET_LIB=<libsbtsnet-mock.so>"]
async fn tailscale_mock_ssh_and_taildrop_api() {
    mock_gate();
    let config = r#"{
          "log": {"disabled": true},
          "services": [
            {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 0}
          ],
          "endpoints": [
            {"type": "tailscale", "tag": "ts", "hostname": "mock",
              "state_directory": "/tmp/sb-tsnet-mock-state"}
          ],
          "outbounds": [{"type": "direct", "tag": "direct"}]
        }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    engine.start_endpoints().await.unwrap();
    let addr = engine.service_addr("api").unwrap();

    // SSH: start{endpointTag, peerAddress, username}, input
    // echo, input exit. Mock sends banner + ready first.
    let mut start = proto_string(1, "ts");
    start.extend(proto_string(2, "peer.ts.net"));
    start.extend(proto_string(3, "root"));
    let input = |data: &[u8]| proto_message(2, &proto_message(1, data));
    let (payloads, status) = grpc_bidi(
        addr,
        "StartTailscaleSSHSession",
        vec![
            proto_message(1, &start),
            input(b"hello\n"),
            input(b"exit\n"),
        ],
    )
    .await;
    assert_eq!(status, "0");
    let joined: Vec<u8> = payloads.concat();
    assert!(
        String::from_utf8_lossy(&joined).contains("mock banner"),
        "{joined:?}"
    );
    assert!(String::from_utf8_lossy(&joined).contains("hello"));
    // exit message: field 4 submessage present.
    assert!(
        payloads.iter().any(|p| p.first() == Some(&0x22)),
        "{payloads:?}"
    );

    // SSH unreachable peer: in-band error, status OK
    // (official finishWithError).
    let mut start = proto_string(1, "ts");
    start.extend(proto_string(2, "unreachable.ts.net"));
    let (payloads, status) = grpc_bidi(
        addr,
        "StartTailscaleSSHSession",
        vec![proto_message(1, &start)],
    )
    .await;
    assert_eq!(status, "0");
    assert!(
        String::from_utf8_lossy(&payloads.concat()).contains("mock unreachable"),
        "{payloads:?}"
    );

    // Taildrop: start{endpointTag, peerStableID,
    // files[{name,size}]}, chunk, fileDone -> progress
    // completed, status 0.
    let mut file = proto_string(1, "hello.txt");
    file.extend([0x10, 5]); // size=5
    let mut start = proto_string(1, "ts");
    start.extend(proto_string(2, "mock-peer"));
    start.extend(proto_message(3, &file));
    let chunk = proto_message(2, &proto_message(1, b"hello"));
    let done = proto_message(3, &[]);
    let (payloads, status) = grpc_bidi(
        addr,
        "SendTaildropFiles",
        vec![proto_message(1, &start), chunk, done],
    )
    .await;
    assert_eq!(status, "0", "{payloads:?}");
    // Final progress{fileIndex=0, sentBytes=5,
    // fileCompleted=true}: field 1 message containing 0x18 0x01.
    assert!(
        payloads
            .iter()
            .any(|p| p.windows(2).any(|w| w == [0x18, 0x01])),
        "{payloads:?}"
    );

    // Taildrop unknown peer: gRPC error naming the peer.
    let mut start = proto_string(1, "ts");
    start.extend(proto_string(2, "no-such-peer"));
    start.extend(proto_message(3, &file));
    let (_payloads, status) = grpc_bidi(
        addr,
        "SendTaildropFiles",
        vec![proto_message(1, &start), proto_message(3, &[])],
    )
    .await;
    assert_ne!(status, "0");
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

/// DERP client handshake; panics if admission denies (server
/// closes before ServerInfo).
async fn derp_connect(addr: std::net::SocketAddr, private: [u8; 32]) {
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    stream
        .write_all(b"GET /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head).contains("101"), "{head:?}");
    async fn read_frame(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> (u8, Vec<u8>) {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await.unwrap();
        let len = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        (header[0], payload)
    }
    let (frame_type, payload) = read_frame(&mut stream).await;
    assert_eq!(frame_type, 0x01);
    let server_public: [u8; 32] = payload[8..40].try_into().unwrap();
    let public =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private)).to_bytes();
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
    let mut frame = vec![0x02u8];
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await.unwrap();
    stream.flush().await.unwrap();
    let (frame_type, _payload) = read_frame(&mut stream).await;
    assert_eq!(frame_type, 0x03);
}

#[tokio::test]
#[ignore = "needs mock sidecar: SING_BOX_TSNET_LIB=<libsbtsnet-mock.so>"]
async fn derp_verify_client_endpoint_admission() {
    mock_gate();
    // Mock peer node key is X25519([7;32]); that client is
    // admitted via verify_client_endpoint, others denied
    // (official derp Admission Sources / HasNodeKey).
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_lines: Vec<String> = cert.cert.pem().lines().map(str::to_string).collect();
    let key_lines: Vec<String> = cert
        .key_pair
        .serialize_pem()
        .lines()
        .map(str::to_string)
        .collect();
    let tls = format!(
        r#"{{"enabled":true,"server_name":"localhost","certificate":{},"key":{}}}"#,
        serde_json::to_string(&cert_lines).unwrap(),
        serde_json::to_string(&key_lines).unwrap()
    );
    let dir = std::env::temp_dir().join(format!("singbox-rust-derp-ts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "services": [
            {{"type": "derp", "tag": "derp", "listen": "127.0.0.1", "listen_port": 0,
              "config_path": {path:?}, "tls": {tls},
              "verify_client_endpoint": ["ts"]}}
          ],
          "endpoints": [
            {{"type": "tailscale", "tag": "ts", "hostname": "mock",
              "state_directory": "/tmp/sb-tsnet-mock-state"}}
          ],
          "outbounds": [{{"type": "direct", "tag": "direct"}}]
        }}"#,
        path = dir.join("derp.json").to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    // Services start before endpoints; admission resolves
    // the endpoint lazily.
    engine.start_services().await.unwrap();
    engine.start_endpoints().await.unwrap();
    let addr = engine.service_addr("derp").unwrap();
    derp_connect(addr, [7u8; 32]).await;
    let denied = tokio::spawn(async move {
        derp_connect(addr, [9u8; 32]).await;
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(30), denied)
            .await
            .expect("denied connect hung")
            .is_err(),
        "non-netmap client must not complete derp handshake"
    );
}

#[tokio::test]
#[ignore = "needs mock sidecar: SING_BOX_TSNET_LIB=<libsbtsnet-mock.so>"]
async fn tailscale_exit_node_reference_selection() {
    // Tag Options exit_node: the reference matching the
    // endpoint's configured exit node dials; a different
    // exit node is an explicit error (tsnet has no
    // per-dial exit node), never a silent direct dial.
    mock_gate();
    let echo_port = spawn_tcp_echo().await;
    let config = |final_ref: &str| {
        format!(
            r#"{{
              "log": {{"disabled": true}},
              "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                             "listen": "127.0.0.1", "listen_port": 0}}],
              "endpoints": [{{"type": "tailscale", "tag": "ts",
                              "hostname": "mock-exit",
                              "state_directory": "/tmp/sb-tsnet-mock-exit-state",
                              "exit_node": "exit-a"}}],
              "outbounds": [{{"type": "direct", "tag": "direct"}}],
              "route": {{"final": {final_ref}}}
            }}"#
        )
    };
    async fn socks_echo(mixed: std::net::SocketAddr, echo_port: u16) -> Result<Vec<u8>, u8> {
        let mut stream = TcpStream::connect(mixed).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&echo_port.to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.unwrap();
        if reply[1] != 0 {
            return Err(reply[1]);
        }
        stream.write_all(b"exit node").await.unwrap();
        let mut echoed = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        Ok(echoed.to_vec())
    }

    let engine =
        Engine::new(option::parse(&config(r#"{"tag": "ts", "exit_node": "exit-a"}"#)).unwrap());
    engine.start_endpoints().await.unwrap();
    let addrs = engine.start_inbounds().await.unwrap();
    assert_eq!(
        socks_echo(addrs["mixed-in"], echo_port).await.unwrap(),
        b"exit node"
    );
    drop(engine);

    let engine =
        Engine::new(option::parse(&config(r#"{"tag": "ts", "exit_node": "exit-b"}"#)).unwrap());
    engine.start_endpoints().await.unwrap();
    let addrs = engine.start_inbounds().await.unwrap();
    assert!(
        socks_echo(addrs["mixed-in"], echo_port).await.is_err(),
        "mismatched exit_node must fail explicitly"
    );
}

#[tokio::test]
#[ignore = "needs the local tsnet mock"]
async fn batch116_taildrop_transfer_and_absent_inbox() {
    mock_gate();
    let dir = std::env::temp_dir().join(format!("batch116-drop-{}", std::process::id()));
    let config = format!(
        r#"{{
        "log":{{"disabled":true}},
        "services":[{{"type":"api","tag":"api","listen":"127.0.0.1","listen_port":0}}],
        "endpoints":[{{"type":"tailscale","tag":"ts","hostname":"mock","state_directory":{dir:?}}}],
        "outbounds":[{{"type":"direct","tag":"d"}}]
    }}"#
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    engine.start_endpoints().await.unwrap();
    let addr = engine.service_addr("api").unwrap();
    let request = proto_string(1, "ts");
    for (method, status) in [
        ("MarkTaildropInboxRead", "0"),
        ("CancelTaildropReceiving", "0"),
        ("DownloadTaildropFile", "5"),
        ("DeleteTaildropFile", "5"),
    ] {
        let (_, actual) = grpc_bidi(addr, method, vec![request.clone()]).await;
        assert_eq!(actual, status, "{method}");
    }
    let mut start = request;
    start.extend(proto_string(2, "mock-peer"));
    for (name, size) in [("empty", 0), ("second", 3)] {
        let mut file = proto_string(1, name);
        file.extend([0x10, size]);
        start.extend(proto_message(3, &file));
    }
    let done = proto_message(3, &[]);
    let chunk = |data: &[u8]| proto_message(2, &proto_message(1, data));
    let (responses, status) = grpc_bidi(
        addr,
        "SendTaildropFiles",
        vec![
            proto_message(1, &start),
            done.clone(),
            chunk(&[]),
            chunk(b"ab"),
            chunk(b"c"),
            done,
        ],
    )
    .await;
    assert_eq!(status, "0");
    assert_eq!(
        responses
            .iter()
            .filter(|m| m.windows(2).any(|w| w == [0x18, 1]))
            .count(),
        2
    );
    engine.close_endpoints().await;
}

#[tokio::test]
#[ignore = "local tsnet mock and hosts DNS only"]
async fn tailscale_no_upstream_uses_kernel_dns_without_recursion() {
    mock_gate();
    for (accept, recursive) in [(true, false), (false, false), (true, true)] {
        let mut config = serde_json::json!({
            "log":{"disabled":true},
            "dns":{"servers":[
              {"type":"tailscale","tag":"tail","endpoint":"ts","accept_default_resolvers":accept},
              {"type":"hosts","tag":"kernel","predefined":{"outside.test":"192.0.2.87"}}
            ],"final":"tail"},
            "endpoints":[{"type":"tailscale","tag":"ts","hostname":"mock","ephemeral":true}],
            "outbounds":[{"type":"direct","tag":"direct"}]
        });
        if !recursive {
            config["route"] = serde_json::json!({"default_domain_resolver":"kernel"});
        }
        let engine = Engine::new(option::parse(&config.to_string()).unwrap());
        engine.start_endpoints().await.unwrap();
        let q = dns::Message::query(237, "outside.test", 1);
        let answer = tokio::time::timeout(Duration::from_secs(3), engine.dns_exchange(&q, "test"))
            .await
            .expect("DNS loop");
        if accept && !recursive {
            let r = answer.unwrap();
            assert_eq!(r.id, q.id);
            assert_eq!(r.answers[0].ip(), Some("192.0.2.87".parse().unwrap()));
        } else {
            assert!(!answer.is_ok_and(|r| !r.answers.is_empty()));
        }
        let q = dns::Message::query(238, "mock.ts.net", 1);
        let response = engine.dns_exchange(&q, "test").await.unwrap();
        assert_eq!(
            response.answers[0].ip(),
            Some("100.64.0.99".parse().unwrap())
        );
        engine.close_endpoints().await;
    }
}
