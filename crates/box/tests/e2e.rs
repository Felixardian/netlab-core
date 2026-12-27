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
            {{"type":"direct","tag":"direct","connect_timeout":"4s"}},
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
    assert!(err.contains("unknown outbound type: nosuchtype"), "{err}");
    // socks inbound is implemented now; redirect/tproxy are
    // implemented on Linux/Android (SO_ORIGINAL_DST).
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

/// SOCKS4/4a outbound (protocol/socks/outbound.go Version4/4a):
/// mock SOCKS4 server forwards to the echo target; 4a sends the
/// domain after the userid with the 0.0.0.x marker.
#[tokio::test]
async fn socks4_and_4a_outbound() {
    let echo = echo_server().await;
    for version in ["4", "4a"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut head = [0u8; 8];
                    if stream.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    assert_eq!(head[0], 0x04);
                    assert_eq!(head[1], 0x01);
                    // userid, NUL-terminated
                    let mut byte = [0u8; 1];
                    loop {
                        if stream.read_exact(&mut byte).await.is_err() || byte[0] == 0 {
                            break;
                        }
                    }
                    if head[4..7] == [0, 0, 0] && head[7] != 0 {
                        // 4a domain, NUL-terminated
                        loop {
                            if stream.read_exact(&mut byte).await.is_err() || byte[0] == 0 {
                                break;
                            }
                        }
                    }
                    let mut upstream = TcpStream::connect(echo).await.unwrap();
                    let _ = stream.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await;
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
        });
        let json = format!(
            r#"{{"inbounds":[{{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}}],
                "outbounds":[{{"type":"socks","tag":"proxy","server":"127.0.0.1",
                  "server_port":{},"version":"{version}","username":"u"}}],
                "route":{{"final":"proxy"}}}}"#,
            socks_addr.port()
        );
        let (_engine, mixed) = engine_from(&json).await;
        let got = socks5_echo(mixed, echo, b"socks4-hello").await;
        assert_eq!(got, b"socks4-hello", "version {version}");
    }
    // Unknown version errors with the official wording shape.
    let err = option::parse(
        r#"{"outbounds":[{"type":"socks","tag":"p","server":"127.0.0.1","server_port":1080,"version":"6"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("unknown version: 6"), "{err}");
}

/// B-T1: close_connection / close_all_connections must wake
/// pending reads/writes so idle tracked connections actually
/// disconnect (official trafficcontrol Close closes the
/// underlying connection), not just set a flag checked on the
/// next byte.
#[tokio::test]
async fn close_connection_wakes_idle_relay() {
    let echo = echo_server().await;
    let (engine, proxy) = engine_from(
        r#"{
          "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
          "outbounds": [{"type":"direct","tag":"direct"}]
        }"#,
    )
    .await;
    async fn idle_socks5(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.unwrap();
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
        stream
    }
    async fn assert_disconnected(stream: &mut TcpStream, what: &str) {
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut byte))
            .await
            .unwrap_or_else(|_| panic!("{what}: idle connection not disconnected"));
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "{what}: expected EOF/reset, got {read:?}"
        );
    }
    let mut first = idle_socks5(proxy, echo).await;
    // The relay is now idle: pending reads on both sides.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let ids: Vec<String> = engine
        .connections_info()
        .into_iter()
        .map(|info| info.id)
        .collect();
    assert_eq!(ids.len(), 1, "tracked connections: {ids:?}");
    assert!(engine.close_connection(&ids[0]));
    assert_disconnected(&mut first, "close_connection").await;
    // A fresh connection is untouched by the earlier close
    // and still relays; close_all then disconnects it too.
    let mut second = idle_socks5(proxy, echo).await;
    second.write_all(b"alive").await.unwrap();
    let mut got = [0u8; 5];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        second.read_exact(&mut got),
    )
    .await
    .expect("second connection still relays")
    .unwrap();
    assert_eq!(&got, b"alive");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    engine.close_all_connections();
    assert_disconnected(&mut second, "close_all_connections").await;
    // Relay tasks exited and unregistered both connections.
    for _ in 0..50 {
        if engine.connections_info().is_empty() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!(
        "connections still tracked after close_all: {:?}",
        engine
            .connections_info()
            .into_iter()
            .map(|info| info.id)
            .collect::<Vec<_>>()
    );
}
