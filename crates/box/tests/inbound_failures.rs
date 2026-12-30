//! Beta.6 control replies and close semantics. All sockets are loopback-only.
use singbox::Engine;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn start(action: &str) -> (Arc<Engine>, SocketAddr) {
    let json = format!(
        r#"{{
          "inbounds":[{{"type":"mixed","tag":"local","listen":"127.0.0.1","listen_port":0,"udp_timeout":"150ms"}}],
          "outbounds":[{{"type":"block","tag":"blocked"}}],
          "route":{{"rules":[{action}],"final":"blocked"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let addr = engine.start_inbounds().await.unwrap()["local"];
    (engine, addr)
}

async fn socks(addr: SocketAddr, command: u8) -> (TcpStream, [u8; 10]) {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    client
        .write_all(&[5, command, 0, 1, 127, 0, 0, 1, 0, 7])
        .await
        .unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    (client, reply)
}

async fn eof(client: &mut TcpStream) {
    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn socks_route_and_block_have_distinct_failure_replies() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (action, code) in [("", 2), (r#"{"network":"tcp","action":"reject"}"#, 1)] {
            let (_engine, addr) = start(action).await;
            let (mut client, reply) = socks(addr, 1).await;
            assert_eq!(reply, [5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
            eof(&mut client).await;
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(&[4, 1, 0, 7, 127, 0, 0, 1, 0])
                .await
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            // sing/socks4.WriteResponse omits the invalid address slice.
            assert_eq!(response.len(), 4);
            assert_eq!(response, [0, 91, 0, 0]);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_sniff_commits_only_one_reply() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_engine, addr) =
            start(r#"{"network":"tcp","action":"sniff","sniffer":["http"],"timeout":"1s"}"#).await;
        let (mut client, reply) = socks(addr, 1).await;
        assert_eq!(reply[1], 0);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: local.invalid\r\n\r\n")
            .await
            .unwrap();
        eof(&mut client).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_connect_ack_and_forward_errors_are_distinct() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_engine, addr) = start("").await;
        for (line, expected) in [
            ("CONNECT 127.0.0.1:7 HTTP/1.0", "HTTP/1.0 200"),
            ("GET http://127.0.0.1:7/ HTTP/1.1", "HTTP/1.1 502"),
            ("GET / HTTP/1.1", "HTTP/1.1 400"),
            ("CONNECT :7 HTTP/1.1", "HTTP/1.1 400"),
        ] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(format!("{line}\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut response = Vec::new();
            if let Err(err) = client.read_to_end(&mut response).await {
                assert!(expected.ends_with("200"));
                assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
            }
            assert!(response.starts_with(expected.as_bytes()));
            assert_eq!(response.windows(5).filter(|w| *w == b"HTTP/").count(), 1);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_association_ends_on_idle_or_control_input() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_engine, addr) = start("").await;
        for byte in [true, false] {
            let (mut client, reply) = socks(addr, 3).await;
            assert_eq!(reply[1], 0);
            if byte {
                client.write_all(&[1]).await.unwrap();
            }
            eof(&mut client).await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn default_handshake_and_tor_options_are_checked() {
    for json in [
        r#"{"inbounds":[{"type":"shadowtls","version":1}]}"#,
        r#"{"inbounds":[{"type":"shadowtls","version":2,"handshake_for_server_name":{"local.invalid":{"server":"127.0.0.1","server_port":7}}}]}"#,
    ] {
        let Err(err) = option::parse(json) else {
            panic!("missing default accepted")
        };
        assert!(err.to_string().contains("missing default handshake"));
    }
    assert!(option::parse(r#"{"inbounds":[{"type":"shadowtls","version":1,"handshake":{"server":"127.0.0.1","server_port":7}}]}"#).is_ok());
    assert!(option::parse(r#"{"outbounds":[{"type":"tor","network":"udp"}]}"#).is_err());
    assert!(option::parse(r#"{"outbounds":[{"type":"tor"}]}"#).is_ok());
}

/// Compare exact payload and the TCP terminal event independently.
async fn exchange(addr: SocketAddr, request: &[u8], reset: bool) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut response = Vec::new();
        let end = client.read_to_end(&mut response).await;
        if reset {
            assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        } else {
            end.unwrap();
        }
        response
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn socks4_boundaries_and_early_failure() {
    let (_engine, addr) = start("").await;
    for domain in [false, true] {
        let mut request = if domain {
            vec![4, 1, 0, 7, 0, 0, 0, 1, 0]
        } else {
            vec![4, 1, 0, 7, 127, 0, 0, 1]
        };
        request.extend([b'x'; 255]);
        request.push(0);
        assert_eq!(exchange(addr, &request, false).await, [0, 91, 0, 0]);
        *request.last_mut().unwrap() = b'x';
        assert!(exchange(addr, &request, true).await.is_empty());
    }
    assert_eq!(
        exchange(addr, &[4, 2, 0, 7, 127, 0, 0, 1, 0], true).await,
        [0, 91, 0, 0]
    );
}

#[tokio::test]
async fn socks5_method_and_request_order() {
    let (_engine, addr) = start("").await;
    for greeting in [vec![5, 0], vec![5, 1, 1], vec![5, 1, 2], vec![5, 1, 128]] {
        let req = [greeting, vec![5, 1, 77, 1, 127, 0, 0, 1, 0, 7]].concat();
        assert_eq!(
            exchange(addr, &req, false).await,
            [5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0]
        );
    }
    assert_eq!(exchange(addr, &[5, 1, 0, 5, 2, 0, 9], true).await, [5, 0]);
    assert_eq!(
        exchange(addr, &[5, 1, 0, 5, 2, 0, 1, 127, 0, 0, 1, 0, 7], true).await,
        [5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0]
    );
}

#[tokio::test]
async fn http_large_headers_and_parser_errors() {
    let (_engine, addr) = start("").await;
    let mut input = b"CONNECT 127.0.0.1:7 HTTP/1.1\r\nX: ".to_vec();
    input.resize(1 << 20, b'x');
    input.extend_from_slice(b"\r\n\r\n");
    assert_eq!(
        exchange(addr, &input, true).await,
        b"HTTP/1.1 200 Connection established\r\n\r\n"
    );
    for header in [
        "missing-colon",
        "Host: a\r\nHost: b",
        "Content-Length: x",
        "X: bad\x00value",
    ] {
        let wire = format!("CONNECT 127.0.0.1:7 HTTP/1.1\r\n{header}\r\n\r\n");
        assert_eq!(exchange(addr,wire.as_bytes(),false).await,b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 12\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBad Request\n");
    }
}
