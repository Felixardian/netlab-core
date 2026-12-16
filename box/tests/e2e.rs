use singbox::Engine;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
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

async fn engine_from(json: &str) -> (std::sync::Arc<Engine>, SocketAddr) {
    let options = option::parse(json).unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    (engine, *addrs.values().next().unwrap())
}

async fn socks5_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target.ip() {
        std::net::IpAddr::V4(ip) => req.extend_from_slice(&ip.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    stream.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await.unwrap();
    got
}

#[tokio::test]
async fn mixed_socks_and_http_via_selector_to_direct() {
    let echo = echo_server().await;
    let (engine, proxy) = engine_from(
        r#"{
          "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
          "outbounds": [
            {"type":"direct","tag":"direct"},
            {"type":"block","tag":"block"},
            {"type":"selector","tag":"sel","outbounds":["direct","block"],"default":"direct"}
          ],
          "route": {"rules": [
            {"inbound":"in","action":"route","outbound":"sel"}
          ], "final": "block"}
        }"#,
    )
    .await;
    assert_eq!(socks5_echo(proxy, echo, b"hello").await, b"hello");

    // HTTP CONNECT
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut resp = [0u8; 39];
    stream.read_exact(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("200"));
    stream.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");

    // Selector switch to block: dialing must fail.
    engine.select("sel", "block").unwrap();
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_ne!(head[1], 0x00);
    assert!(engine.select("sel", "nope").is_err());
}

#[tokio::test]
async fn socks_outbound_with_auth_and_detour() {
    let echo = echo_server().await;
    // Upstream: mixed inbound with users, direct out.
    let (_upstream, upstream_addr) = engine_from(
        r#"{
          "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0,
                        "users":[{"username":"u","password":"p"}]}],
          "outbounds": [{"type":"direct","tag":"direct"}]
        }"#,
    )
    .await;
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"socks","tag":"socks-out","server":"127.0.0.1","server_port":{},
              "version":"5","username":"u","password":"p","detour":"direct"}},
            {{"type":"urltest","tag":"auto","outbounds":["socks-out","direct"],
              "url":"https://www.gstatic.com/generate_204","interval":"3m","tolerance":50}}
          ],
          "route": {{"final":"auto"}}
        }}"#,
        upstream_addr.port()
    );
    let (_engine, proxy) = engine_from(&json).await;
    assert_eq!(socks5_echo(proxy, echo, b"via-socks").await, b"via-socks");
}

#[tokio::test]
async fn reject_rule_and_unimplemented_listed() {
    let echo = echo_server().await;
    let json = r#"{
          "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
          "outbounds": [{"type":"direct","tag":"direct"}],
          "route": {"rules":[{"ip_cidr":"127.0.0.0/8","action":"reject"}],"final":"direct"}
        }"#;
    let (_engine, proxy) = engine_from(json).await;
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_ne!(head[1], 0x00);

    // tun inbound is implemented (see tests/tun.rs); tor outbound
    // is modeled (dial errors explicitly, protocol7); other
    // unported types still error explicitly, listed together.
    let err = option::parse(
        r#"{"inbounds":[{"type":"socks","tag":"socks-in"}],
            "outbounds":[{"type":"nosuchtype","tag":"v"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("unimplemented outbound type: nosuchtype"),
        "{err}"
    );
    // socks inbound is implemented now; redirect is modeled but
    // its runtime errors explicitly at startup.
    assert!(option::parse(
        r#"{"inbounds":[{"type":"socks","tag":"socks-in","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#
    )
    .is_ok());
    assert!(option::parse(
        r#"{"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/24"]}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#
    )
    .is_ok());
}
