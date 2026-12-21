//! Tailscale endpoint through the tsnet sidecar ABI with the
//! stdlib mock sidecar (`endpoint/tsnet-go/mock`): direct
//! host dial/listen instead of a tailnet. This proves host
//! loading, config mapping, loopback proxying, DNS transport
//! selection and certificate provider fetching — not real
//! tailnet interop (needs a real auth key / control server).
//!
//! Run: build the mock (see endpoint/tsnet-go/README.md),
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
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "dns": {{
            "servers": [
              {{"type": "tailscale", "tag": "ts-dns", "endpoint": "ts",
                "accept_search_domain": true}}
            ],
            "final": "ts-dns"
          }},
          "certificate_providers": [
            {{"type": "tailscale", "tag": "ts-cert", "endpoint": "ts"}}
          ],
          "inbounds": [
            {{"type": "mixed", "tag": "mixed-in",
              "listen": "127.0.0.1", "listen_port": 0}}
          ],
          "endpoints": [
            {{"type": "tailscale", "tag": "ts", "hostname": "mock",
              "state_directory": "/tmp/sb-tsnet-mock-state"}}
          ],
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"final": "ts"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&config).unwrap());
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
        .dns_exchange(
            &engine::dns::Message::query(0x1234, "mock.ts.net", 1),
            "test",
        )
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
        .dns_exchange(&engine::dns::Message::query(0x1235, "mock", 1), "test")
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
        .dns_exchange(
            &engine::dns::Message::query(0x1236, "example.com", 1),
            "test",
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("accept_default_resolvers"), "{err}");

    // Certificate provider fetched the mock pair for
    // mock.ts.net; SNI is required and must match.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let provider = loop {
        if let Some(provider) = transport::cert_provider::lookup("ts-cert") {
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
