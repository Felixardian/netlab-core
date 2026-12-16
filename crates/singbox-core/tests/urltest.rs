//! URLTest health-check behavior (protocol/group/urltest.go,
//! common/urltest/urltest.go) + selector persistence, via sing-box JSON.

use singbox_core::Engine;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// HTTP probe target: answers HEAD with 204.
async fn probe_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

/// Minimal SOCKS5 server that delays the connect reply, to make its
/// member measurably slower.
async fn slow_socks_server(delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = [0u8; 3];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 4];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let _ = stream.read_exact(&mut ip).await;
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = stream.read_exact(&mut len).await;
                        let mut name = vec![0u8; len[0] as usize];
                        let _ = stream.read_exact(&mut name).await;
                        String::from_utf8_lossy(&name).into_owned()
                    }
                    _ => return,
                };
                let mut port = [0u8; 2];
                let _ = stream.read_exact(&mut port).await;
                tokio::time::sleep(delay).await;
                let Ok(mut upstream) =
                    TcpStream::connect((host.as_str(), u16::from_be_bytes(port))).await
                else {
                    return;
                };
                let _ = stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    addr
}

fn engine(json: &str) -> Arc<Engine> {
    Engine::new(singbox_config::parse(json).unwrap())
}

#[tokio::test]
async fn dead_member_repicks_to_alive() {
    let probe = probe_server().await;
    // Dead member first: socks to a port nothing listens on.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["dead","direct"],
              "url":"http://127.0.0.1:{}/generate_204","interval":"1h","idle_timeout":"2h"}},
            {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":{dead_port}}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"auto"}}}}"#,
        probe.port()
    );
    let engine = engine(&json);
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies.contains_key("direct"), "{latencies:?}");
    assert!(!latencies.contains_key("dead"), "{latencies:?}");
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("direct"));
    assert_eq!(engine.urltest_latencies("auto"), latencies);
}

#[tokio::test]
async fn tolerance_keeps_slower_first_member() {
    let probe = probe_server().await;
    let slow = slow_socks_server(Duration::from_millis(150)).await;
    let make = |tolerance: u16| {
        engine(&format!(
            r#"{{"outbounds":[
                {{"type":"urltest","tag":"auto","outbounds":["slow","direct"],
                  "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h",
                  "tolerance":{tolerance}}},
                {{"type":"socks","tag":"slow","server":"127.0.0.1","server_port":{}}},
                {{"type":"direct","tag":"direct"}}],
               "route":{{"final":"auto"}}}}"#,
            probe.port(),
            slow.port()
        ))
    };
    // Huge tolerance: faster member does not beat first by > tolerance.
    let engine = make(10000);
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies["slow"] > latencies["direct"], "{latencies:?}");
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("slow"));
    // Tiny tolerance: fastest wins.
    let engine = make(1);
    engine.urltest_check("auto").await.unwrap();
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("direct"));
}

#[tokio::test]
async fn selector_persistence_roundtrip_and_atomic_reject() {
    let json = r#"{"outbounds":[
        {"type":"selector","tag":"sel","outbounds":["a","b"],"default":"a"},
        {"type":"direct","tag":"a"},
        {"type":"direct","tag":"b"}],
       "route":{"final":"sel"}}"#;
    let engine = engine(json);
    engine.select("sel", "b").unwrap();
    let saved = engine.selections();
    assert_eq!(saved, HashMap::from([("sel".into(), "b".into())]));

    let engine2 = self::engine(json);
    engine2.restore_selections(saved).unwrap();
    assert_eq!(engine2.selections()["sel"], "b");

    // Illegal restore (unknown group + non-member) applies nothing.
    let bad = HashMap::from([
        ("sel".into(), "a".into()),
        ("nope".into(), "a".into()),
        ("a".into(), "b".into()),
    ]);
    let err = engine2.restore_selections(bad).unwrap_err().to_string();
    assert!(err.contains("unknown outbound: nope"), "{err}");
    assert!(err.contains("a is not a selector"), "{err}");
    assert_eq!(engine2.selections()["sel"], "b");
}
