//! SIP003 plugin outbound e2e (transport/sip003/{obfs,v2ray}.go,
//! transport/simple-obfs/{http,tls}.go): rust ss client with
//! plugin -> fake plugin server (official wire format) -> rust
//! ss inbound -> echo. Official sing-box has no plugin server,
//! so the fake servers here implement the server half of
//! simple-obfs / v2ray-plugin (ws + sing-vmess mux frames).

use singbox::Engine;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

async fn ss_server() -> (Arc<Engine>, u16) {
    let config = r#"{"inbounds":[{"type":"shadowsocks","tag":"in","listen":"127.0.0.1","listen_port":0,"method":"aes-128-gcm","password":"plugin-pw-123"}],
        "outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#;
    let engine = Engine::new(option::parse(config).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    (engine, addrs.values().next().unwrap().port())
}

async fn client(plugin: &str, plugin_opts: &str, server_port: u16) -> (Arc<Engine>, u16) {
    let config = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
        "outbounds":[{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{server_port},"method":"aes-128-gcm","password":"plugin-pw-123","plugin":"{plugin}","plugin_opts":"{plugin_opts}"}},{{"type":"direct","tag":"direct"}}],
        "route":{{"final":"proxy"}}}}"#
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    (engine, addrs.values().next().unwrap().port())
}

async fn socks5_echo(mixed_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut head))
        .await
        .expect("socks connect timeout")
        .unwrap();
    assert_eq!(head[1], 0, "socks connect failed");
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut out))
        .await
        .expect("echo timeout")
        .unwrap();
    out
}

async fn read_until(stream: &mut TcpStream, needle: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(idx) = buf.windows(needle.len()).position(|w| w == needle) {
            let rest = buf.split_off(idx + needle.len());
            return rest;
        }
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "eof waiting for header");
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// simple-obfs http server half: strip request headers, prepend
/// a fake 101 response, then raw relay.
async fn obfs_http_server(ss_port: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let rest = read_until(&mut client, b"\r\n\r\n").await;
                let mut upstream = TcpStream::connect(("127.0.0.1", ss_port)).await.unwrap();
                upstream.write_all(&rest).await.unwrap();
                let (mut cr, mut cw) = client.into_split();
                let (mut ur, mut uw) = upstream.into_split();
                let a = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut cr, &mut uw).await;
                });
                let b = tokio::spawn(async move {
                    let _ = cw
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy(&mut ur, &mut cw).await;
                });
                let _ = tokio::join!(a, b);
            });
        }
    });
    port
}

/// simple-obfs tls server half: parse ClientHello session-ticket
/// payload, reply fake flight (105 bytes + len + first payload),
/// then 0x17 records both ways.
async fn obfs_tls_server(ss_port: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                // ClientHello record
                let mut head = [0u8; 5];
                client.read_exact(&mut head).await.unwrap();
                let len = u16::from_be_bytes([head[3], head[4]]) as usize;
                let mut hello = vec![0u8; len];
                client.read_exact(&mut hello).await.unwrap();
                // session ticket ext 0x0023
                let mut payload = Vec::new();
                let mut i = 0;
                while i + 4 <= hello.len() {
                    if hello[i] == 0 && hello[i + 1] == 0x23 {
                        let elen = u16::from_be_bytes([hello[i + 2], hello[i + 3]]) as usize;
                        payload = hello[i + 4..i + 4 + elen].to_vec();
                        break;
                    }
                    i += 1;
                }
                assert!(!payload.is_empty(), "no session ticket payload");
                let mut upstream = TcpStream::connect(("127.0.0.1", ss_port)).await.unwrap();
                upstream.write_all(&payload).await.unwrap();
                let (mut cr, mut cw) = client.into_split();
                let (mut ur, mut uw) = upstream.into_split();
                let a = tokio::spawn(async move {
                    loop {
                        let mut h = [0u8; 5];
                        if cr.read_exact(&mut h).await.is_err() {
                            break;
                        }
                        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
                        let mut data = vec![0u8; len];
                        if cr.read_exact(&mut data).await.is_err() {
                            break;
                        }
                        if uw.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                });
                let b = tokio::spawn(async move {
                    let mut first = true;
                    let mut buf = [0u8; 16384];
                    loop {
                        match ur.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if first {
                                    first = false;
                                    // 105-byte fake flight
                                    let mut flight = vec![0x16, 0x03, 0x03];
                                    flight.resize(105, 0);
                                    flight.extend_from_slice(&(n as u16).to_be_bytes());
                                    flight.extend_from_slice(&buf[..n]);
                                    if cw.write_all(&flight).await.is_err() {
                                        break;
                                    }
                                } else {
                                    let mut rec = vec![0x17, 0x03, 0x03];
                                    rec.extend_from_slice(&(n as u16).to_be_bytes());
                                    rec.extend_from_slice(&buf[..n]);
                                    if cw.write_all(&rec).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
                let _ = tokio::join!(a, b);
            });
        }
    });
    port
}

#[tokio::test]
async fn ss_plugin_obfs_http() {
    let echo = echo_server().await;
    let (_server, ss_port) = ss_server().await;
    let plugin_port = obfs_http_server(ss_port).await;
    let (_client, mixed) =
        client("obfs-local", "obfs=http;obfs-host=example.com", plugin_port).await;
    let payload = b"obfs-http-plugin-payload";
    assert_eq!(socks5_echo(mixed, echo, payload).await, payload);
}

#[tokio::test]
async fn ss_plugin_obfs_tls() {
    let echo = echo_server().await;
    let (_server, ss_port) = ss_server().await;
    let plugin_port = obfs_tls_server(ss_port).await;
    let (_client, mixed) =
        client("obfs-local", "obfs=tls;obfs-host=example.com", plugin_port).await;
    let payload = vec![7u8; 4096];
    assert_eq!(socks5_echo(mixed, echo, &payload).await, payload);
}
