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

/// Sec-WebSocket-Accept for the client's key (RFC 6455); the
/// ws client verifies it like sagernet/ws.
fn ws_accept(head: &str) -> String {
    use sha1::Digest;
    let key = head
        .lines()
        .find_map(|line| {
            line.split_once(':').and_then(|(name, value)| {
                name.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| value.trim().to_string())
            })
        })
        .unwrap_or_default();
    let digest =
        sha1::Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in digest.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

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
    tokio::time::timeout(Duration::from_secs(30), s.read_exact(&mut head))
        .await
        .expect("socks connect timeout")
        .unwrap();
    assert_eq!(head[1], 0, "socks connect failed");
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(30), s.read_exact(&mut out))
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

async fn read_head_until(stream: &mut TcpStream, needle: &[u8]) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(idx) = buf.windows(needle.len()).position(|w| w == needle) {
            let rest = buf.split_off(idx + needle.len());
            return (String::from_utf8_lossy(&buf).into_owned(), rest);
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

/// v2ray-plugin server half: websocket accept, then sing-vmess
/// mux frames (first frame carries v1.mux.cool address; payload
/// frames [meta_len u16][id u16][status u8][option u8]
/// [payload_len u16][payload]).
async fn v2ray_plugin_server(ss_port: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (head, rest) = read_head_until(&mut client, b"\r\n\r\n").await;
                assert!(rest.is_empty());
                client
                    .write_all(
                        format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                            ws_accept(&head)
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                let upstream = TcpStream::connect(("127.0.0.1", ss_port)).await.unwrap();
                let (mut cr, mut cw) = client.into_split();
                let (mut ur, mut uw) = upstream.into_split();
                // ws frames -> mux unwrap -> upstream
                let a = tokio::spawn(async move {
                    let mut pending: Vec<u8> = Vec::new();
                    loop {
                        // one ws frame
                        let mut head = [0u8; 2];
                        if cr.read_exact(&mut head).await.is_err() {
                            break;
                        }
                        let mut len = (head[1] & 0x7f) as usize;
                        if len == 126 {
                            let mut b = [0u8; 2];
                            if cr.read_exact(&mut b).await.is_err() {
                                break;
                            }
                            len = u16::from_be_bytes(b) as usize;
                        } else if len == 127 {
                            let mut b = [0u8; 8];
                            if cr.read_exact(&mut b).await.is_err() {
                                break;
                            }
                            len = u64::from_be_bytes(b) as usize;
                        }
                        let masked = head[1] & 0x80 != 0;
                        let mut mask = [0u8; 4];
                        if masked && cr.read_exact(&mut mask).await.is_err() {
                            break;
                        }
                        let mut data = vec![0u8; len];
                        if cr.read_exact(&mut data).await.is_err() {
                            break;
                        }
                        if masked {
                            for (i, byte) in data.iter_mut().enumerate() {
                                *byte ^= mask[i % 4];
                            }
                        }
                        pending.extend_from_slice(&data);
                        // mux frames
                        loop {
                            if pending.len() < 6 {
                                break;
                            }
                            let meta_len = u16::from_be_bytes([pending[0], pending[1]]) as usize;
                            let status = pending[4];
                            let option = pending[5];
                            if pending.len() < 2 + meta_len {
                                break;
                            }
                            if status == 3 {
                                return;
                            }
                            let mut offset = 2 + meta_len;
                            if option & 1 != 0 {
                                if pending.len() < offset + 2 {
                                    break;
                                }
                                let plen =
                                    u16::from_be_bytes([pending[offset], pending[offset + 1]])
                                        as usize;
                                offset += 2;
                                if pending.len() < offset + plen {
                                    break;
                                }
                                if uw.write_all(&pending[offset..offset + plen]).await.is_err() {
                                    return;
                                }
                                offset += plen;
                            }
                            pending.drain(..offset);
                        }
                    }
                });
                // upstream -> mux wrap -> ws frames (unmasked)
                let b = tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    loop {
                        match ur.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut frame = Vec::new();
                                frame.extend_from_slice(&4u16.to_be_bytes());
                                frame.extend_from_slice(&[0, 0, 2, 1]);
                                frame.extend_from_slice(&(n as u16).to_be_bytes());
                                frame.extend_from_slice(&buf[..n]);
                                // ws binary frame
                                let mut ws = vec![0x82u8];
                                if frame.len() < 126 {
                                    ws.push(frame.len() as u8);
                                } else {
                                    ws.push(126);
                                    ws.extend_from_slice(&(frame.len() as u16).to_be_bytes());
                                }
                                ws.extend_from_slice(&frame);
                                if cw.write_all(&ws).await.is_err() {
                                    break;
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
async fn ss_plugin_v2ray_websocket_mux() {
    let echo = echo_server().await;
    let (_server, ss_port) = ss_server().await;
    let plugin_port = v2ray_plugin_server(ss_port).await;
    let (_client, mixed) = client(
        "v2ray-plugin",
        "mode=websocket;host=example.com;path=/ws;mux=1",
        plugin_port,
    )
    .await;
    let payload = vec![9u8; 8192];
    assert_eq!(socks5_echo(mixed, echo, &payload).await, payload);
}

/// v2ray-plugin mode=quic server half: QUIC (ALPN h3) bidi
/// stream relayed raw to the ss inbound — no mux frames, unlike
/// websocket mode. The self-signed cert rides plugin_opts as
/// certRaw (PEM body), host=localhost is the TLS server name.
#[allow(deprecated)]
#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn ss_plugin_v2ray_quic() {
    assert_eq!(std::env::var("SINGBOX_RUST_UDP_TESTS").unwrap(), "1");
    let echo = echo_server().await;
    let (_server, ss_port) = ss_server().await;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_raw: String = cert
        .cert
        .pem()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key_der)
        .unwrap();
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let quic_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(quic_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let plugin_port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let upstream =
                                TcpStream::connect(("127.0.0.1", ss_port)).await.unwrap();
                            let (mut ur, mut uw) = upstream.into_split();
                            let a = tokio::spawn(async move {
                                let _ = tokio::io::copy(&mut recv, &mut uw).await;
                                let _ = uw.shutdown().await;
                            });
                            let b = tokio::spawn(async move {
                                let _ = tokio::io::copy(&mut ur, &mut send).await;
                                let _ = send.finish();
                            });
                            let _ = tokio::join!(a, b);
                        });
                    }
                }
            });
        }
    });
    let (_client, mixed) = client(
        "v2ray-plugin",
        &format!("mode=quic;tls;host=localhost;certRaw={cert_raw}"),
        plugin_port,
    )
    .await;
    let payload = vec![11u8; 8192];
    assert_eq!(socks5_echo(mixed, echo, &payload).await, payload);
}
