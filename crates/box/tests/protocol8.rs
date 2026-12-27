//! UDP tail batch: TUIC udp_over_stream (UoT), naive QUIC UoT,
//! HTTP outbound CONNECT-UDP (v1 upgrade / v2 extended CONNECT
//! / v3 extended CONNECT, RFC 9298 capsules) and VLESS vision
//! UDP, through sing-box JSON. Servers are minimal
//! self-implementations of the official wire formats
//! (protocol/tuic/outbound.go, protocol/naive/outbound.go,
//! transport/http/{client,client_h2,client_h3,tunnel_client,
//! capsule,connect_udp}.go, sing-vmess vless client + xudp).
//! Real-QUIC tests are `#[ignore]`d and require
//! SINGBOX_RUST_UDP_TESTS=1 (CI gated step; sandbox forbids
//! UDP sendto).

use singbox::udp::UdpAddr;
use singbox::{Engine, Target};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn engine(json: &str) -> Arc<Engine> {
    Engine::new(option::parse(json).unwrap())
}

fn udp_gate() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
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

async fn run_config(outbound_json: String) -> (Arc<Engine>, u16) {
    let config = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{outbound_json},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let engine = engine(&config);
    let mixed = engine.start_inbounds().await.unwrap()["in"].port();
    (engine, mixed)
}

async fn udp_round_trip(engine: &Arc<Engine>, dst: UdpAddr, payload: &[u8]) -> (UdpAddr, Vec<u8>) {
    let target = Target {
        host: dst.host.clone(),
        port: dst.port,
        network: "udp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let conn = engine.listen_packet(&target).await.unwrap();
    conn.send_to(payload, &dst).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), conn.recv_from())
        .await
        .expect("udp echo timeout")
        .unwrap()
}

#[allow(deprecated)]
fn tls_acceptor(alpn: &[&[u8]]) -> tokio_rustls::TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    config.send_tls13_tickets = 0;
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// RFC 9298 datagram capsule [type=0][len][context=0][payload]
/// (small lengths only, test payloads).
fn capsule(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 60);
    let mut out = vec![0u8, (payload.len() + 1) as u8, 0u8];
    out.extend_from_slice(payload);
    out
}

/// Take one capsule payload from buf if complete.
fn take_capsule(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buf.len() < 2 {
        return None;
    }
    assert_eq!(buf[0], 0, "capsule type");
    let len = buf[1] as usize;
    if buf.len() < 2 + len {
        return None;
    }
    let body: Vec<u8> = buf.drain(..2 + len).collect();
    assert_eq!(body[2], 0, "capsule context id");
    Some(body[3..].to_vec())
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

// ---- HTTP/1 CONNECT + CONNECT-UDP upgrade server ----

async fn http1_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                let first = head.lines().next().unwrap_or_default().to_string();
                if first.starts_with("CONNECT ") {
                    let target_port: u16 = first
                        .split_whitespace()
                        .nth(1)
                        .unwrap()
                        .rsplit(':')
                        .next()
                        .unwrap()
                        .parse()
                        .unwrap();
                    let Ok(mut target) = TcpStream::connect(("127.0.0.1", target_port)).await
                    else {
                        return;
                    };
                    if s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut target).await;
                } else {
                    // tunnel_client.go upgrade request.
                    assert!(
                        first.starts_with("GET /.well-known/masque/udp/127.0.0.1/5353/ "),
                        "{first}"
                    );
                    assert!(head.contains("Connection: Upgrade"), "{head}");
                    assert!(head.contains("Upgrade: connect-udp"), "{head}");
                    assert!(head.contains("Capsule-Protocol: ?1"), "{head}");
                    if s.write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    // Unknown capsule type + non-zero context
                    // capsule first: client must skip both.
                    let mut prelude = vec![0x21u8, 3, 1, 2, 3]; // type 33
                    prelude.extend_from_slice(&[0u8, 4, 7, b'x', b'y', b'z']); // ctx 7
                    if s.write_all(&prelude).await.is_err() {
                        return;
                    }
                    let mut buf: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        while let Some(payload) = take_capsule(&mut buf) {
                            if s.write_all(&capsule(&payload)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn http_v1_connect_udp_capsule() {
    let echo = echo_server().await;
    let server = http1_server().await;
    let (engine, mixed) = run_config(format!(
        r#"{{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":1}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello http1").await,
        b"hello http1"
    );
    let dst = UdpAddr::new("127.0.0.1", 5353);
    let (src, payload) = udp_round_trip(&engine, dst.clone(), b"capsule-pkt").await;
    assert_eq!(src, dst);
    assert_eq!(payload, b"capsule-pkt");
    // Bound destination: sending elsewhere errors explicitly.
    let target = Target {
        host: dst.host.clone(),
        port: dst.port,
        network: "udp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let conn = engine.listen_packet(&target).await.unwrap();
    let err = conn
        .send_to(b"x", &UdpAddr::new("127.0.0.1", 9999))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("destination mismatch"), "{err}");
}

// ---- HTTP/2 CONNECT + extended CONNECT server ----

async fn http2_server() -> u16 {
    let acceptor = tls_acceptor(&[b"h2"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut builder = h2::server::Builder::new();
                builder.enable_connect_protocol();
                let Ok(mut h2) = builder.handshake(tls).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = h2.accept().await {
                    tokio::spawn(async move {
                        assert_eq!(request.method(), http::Method::CONNECT);
                        let protocol = request
                            .extensions()
                            .get::<h2::ext::Protocol>()
                            .map(|p| p.as_str().to_string());
                        let path = request.uri().path().to_string();
                        let capsule_header = request
                            .headers()
                            .get("capsule-protocol")
                            .map(|v| v.to_str().unwrap().to_string());
                        let authority = request.uri().authority().map(|a| a.to_string());
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        let Ok(mut send) = respond.send_response(response, false) else {
                            return;
                        };
                        let mut body = request.into_body();
                        if protocol.as_deref() == Some("connect-udp") {
                            assert_eq!(path, "/.well-known/masque/udp/127.0.0.1/5353/");
                            assert_eq!(capsule_header.as_deref(), Some("?1"));
                            let mut buf: Vec<u8> = Vec::new();
                            while let Some(Ok(data)) = body.data().await {
                                let _ = body.flow_control().release_capacity(data.len());
                                buf.extend_from_slice(&data);
                                while let Some(payload) = take_capsule(&mut buf) {
                                    let frame = capsule(&payload);
                                    send.reserve_capacity(frame.len());
                                    let _ = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
                                    if send.send_data(bytes::Bytes::from(frame), false).is_err() {
                                        return;
                                    }
                                }
                            }
                        } else {
                            // Plain CONNECT: :authority is the
                            // destination, body is the tunnel.
                            let authority = authority.unwrap();
                            let target_port: u16 =
                                authority.rsplit(':').next().unwrap().parse().unwrap();
                            let Ok(mut target) =
                                TcpStream::connect(("127.0.0.1", target_port)).await
                            else {
                                return;
                            };
                            while let Some(Ok(data)) = body.data().await {
                                let _ = body.flow_control().release_capacity(data.len());
                                if target.write_all(&data).await.is_err() {
                                    return;
                                }
                                let mut buf = vec![0u8; data.len()];
                                if target.read_exact(&mut buf).await.is_err() {
                                    return;
                                }
                                send.reserve_capacity(buf.len());
                                let _ = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
                                if send.send_data(bytes::Bytes::from(buf), false).is_err() {
                                    return;
                                }
                            }
                        }
                    });
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn http_v2_static_ech_retry() {
    // Generate unrelated old and current lists. Both handshakes must
    // authenticate with the same trust roots, for outer then inner SNI.
    fn pair() -> (String, String) {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sing-box"))
            .args(["generate", "ech-keypair", "cover.test"])
            .output()
            .unwrap();
        assert!(out.status.success());
        let mut configs = String::from_utf8(out.stdout).unwrap();
        let keys = configs.split_off(configs.find("-----BEGIN ECH KEYS-----").unwrap());
        (configs, keys)
    }
    let (old, _) = pair();
    let (_, current) = pair();
    let cert =
        rcgen::generate_simple_self_signed(vec!["cover.test".into(), "inner.test".into()]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = serde_json::json!({"outbounds":[{
        "type":"http", "version":2, "tag":"proxy", "server":"127.0.0.1",
        "server_port":listener.local_addr().unwrap().port(), "disable_version_fallback":true,
        "tls":{"enabled":true, "alpn":["h2"], "server_name":"inner.test",
               "certificate":[cert.cert.pem()], "ech":{"enabled":true, "config":[old]}}
    }]});
    let engine = engine(&config.to_string());
    let server = async {
        let tls = common::InboundTlsOptions {
            enabled: true,
            certificate: vec![cert.cert.pem()],
            key: vec![cert.key_pair.serialize_pem()],
            ech_enabled: true,
            ech_key: vec![current],
            ..Default::default()
        };
        let accept = || async {
            let (socket, _) = listener.accept().await.unwrap();
            tls::ech_server::tls_accept_options(Box::pin(socket), &tls, &["h2"], None).await
        };
        // The outer handshake completes at the server. The client must
        // close it without sending even the first byte of the h2 preface.
        let (mut rejected, outer_alpn) = accept().await.unwrap();
        assert_eq!(outer_alpn.as_deref(), Some("h2"));
        assert_eq!(rejected.read(&mut [0; 1]).await.unwrap(), 0);
        let (socket, alpn) = accept().await.unwrap();
        assert_eq!(alpn.as_deref(), Some("h2"));
        let mut conn = h2::server::handshake(socket).await.unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        let mut send = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        send.send_data(bytes::Bytes::from_static(b"ok"), true)
            .unwrap();
        // Poll the connection to flush the response, rejecting a second stream.
        assert!(conn.accept().await.is_none());
    };
    let client = async {
        let target = Target {
            host: "127.0.0.1".into(),
            port: 17000,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let mut stream = engine.dial_via("proxy", &target).await.unwrap();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
    };
    tokio::select! {
        _ = client => {}
        _ = server => panic!("h2 connection ended before the reply"),
        _ = tokio::time::sleep(Duration::from_secs(10)) => panic!("ECH retry timed out"),
    }
}

#[tokio::test]
async fn http_v2_connect_and_connect_udp() {
    let echo = echo_server().await;
    let server = http2_server().await;
    let (engine, mixed) = run_config(format!(
        r#"{{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":2,
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello http2").await,
        b"hello http2"
    );
    let dst = UdpAddr::new("127.0.0.1", 5353);
    let (src, payload) = udp_round_trip(&engine, dst.clone(), b"h2-capsule").await;
    assert_eq!(src, dst);
    assert_eq!(payload, b"h2-capsule");
}

// TLS server that only speaks HTTP/1.1 (ALPN http/1.1):
// version 2 must fall back, disable_version_fallback errors.
async fn http1_tls_server() -> u16 {
    let acceptor = tls_acceptor(&[b"http/1.1"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if tls.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    buf.push(byte[0]);
                    if buf.len() > 8192 {
                        return;
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let first = head.lines().next().unwrap_or_default().to_string();
                if first.starts_with("CONNECT ") {
                    let target_port: u16 = first
                        .split_whitespace()
                        .nth(1)
                        .unwrap()
                        .rsplit(':')
                        .next()
                        .unwrap()
                        .parse()
                        .unwrap();
                    let Ok(mut target) = TcpStream::connect(("127.0.0.1", target_port)).await
                    else {
                        return;
                    };
                    if tls
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut target).await;
                } else if first.starts_with("GET /.well-known/masque/udp/") {
                    if tls
                        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut buf: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        while let Some(payload) = take_capsule(&mut buf) {
                            if tls.write_all(&capsule(&payload)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn http_v2_fallback_to_http1_and_disable_fallback() {
    let echo = echo_server().await;
    let server = http1_tls_server().await;
    let (engine, mixed) = run_config(format!(
        r#"{{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":2,
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"fallback tcp").await,
        b"fallback tcp"
    );
    let dst = UdpAddr::new("127.0.0.1", 5353);
    let (src, payload) = udp_round_trip(&engine, dst.clone(), b"fallback-udp").await;
    assert_eq!(src, dst);
    assert_eq!(payload, b"fallback-udp");

    // disable_version_fallback: explicit error, no HTTP/1.
    let engine2 = self::engine(&format!(
        r#"{{"outbounds":[{{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":2,
            "disable_version_fallback":true,
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}],
            "route":{{"final":"proxy"}}}}"#
    ));
    let target = Target {
        host: "127.0.0.1".into(),
        port: echo,
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let err = match engine2.dial(&target).await {
        Ok(_) => panic!("dial should fail"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("HTTP/2 unsupported"), "{err}");
}

// ---- VLESS vision UDP mock (sing-vmess vless/client.go) ----

const VLESS_UUID: &str = "123e4567-e89b-12d3-a456-426614174000";

async fn vless_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 18];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                assert_eq!(head[0], 0, "vless version");
                let uuid: [u8; 16] = head[1..17].try_into().unwrap();
                let addons_len = head[17] as usize;
                let mut addons = vec![0u8; addons_len];
                if s.read_exact(&mut addons).await.is_err() {
                    return;
                }
                let mut cmd = [0u8; 1];
                if s.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                if cmd[0] == 3 {
                    // CommandMux (XUDP): flow addons present,
                    // vision padding data plane both ways.
                    assert!(
                        String::from_utf8_lossy(&addons).contains("xtls-rprx-vision"),
                        "xudp flow addons: {addons:?}"
                    );
                    if s.write_all(&[0, 0]).await.is_err() {
                        return;
                    }
                    // Padded block: uuid + cmd + content len +
                    // padding len + content + padding.
                    let mut block_head = [0u8; 21];
                    if s.read_exact(&mut block_head).await.is_err() {
                        return;
                    }
                    assert_eq!(&block_head[..16], &uuid, "vision uuid prefix");
                    let content_len = u16::from_be_bytes([block_head[17], block_head[18]]) as usize;
                    let padding_len = u16::from_be_bytes([block_head[19], block_head[20]]) as usize;
                    let mut content = vec![0u8; content_len + padding_len];
                    if s.read_exact(&mut content).await.is_err() {
                        return;
                    }
                    content.truncate(content_len);
                    // Content is an XUDP frame (status new);
                    // echo it back vision-padded with status
                    // keep, as a server mux session would.
                    if content.len() > 4 {
                        content[4] = 2;
                    }
                    let mut reply = uuid.to_vec();
                    reply.push(0); // command continue
                    reply.extend_from_slice(&(content.len() as u16).to_be_bytes());
                    reply.extend_from_slice(&0u16.to_be_bytes());
                    reply.extend_from_slice(&content);
                    let _ = s.write_all(&reply).await;
                } else {
                    // CommandUDP (packetaddr/plain): upstream
                    // WritePacketRequest writes zero addons and
                    // no vision padding even with flow set.
                    assert_eq!(cmd[0], 2);
                    assert_eq!(addons_len, 0, "packet request zero addons");
                    // vmess addrport: port + family + address.
                    let mut addr_head = [0u8; 3];
                    if s.read_exact(&mut addr_head).await.is_err() {
                        return;
                    }
                    let addr_len = match addr_head[2] {
                        1 => 4,
                        3 => 16,
                        2 => {
                            let mut len = [0u8; 1];
                            if s.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            len[0] as usize
                        }
                        other => panic!("vmess addr family {other}"),
                    };
                    let mut addr = vec![0u8; addr_len];
                    if s.read_exact(&mut addr).await.is_err() {
                        return;
                    }
                    if s.write_all(&[0, 0]).await.is_err() {
                        return;
                    }
                    loop {
                        let mut len = [0u8; 2];
                        if s.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                        if s.read_exact(&mut payload).await.is_err() {
                            return;
                        }
                        let mut reply = len.to_vec();
                        reply.extend_from_slice(&payload);
                        if s.write_all(&reply).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn vless_vision_udp_xudp_packetaddr_plain() {
    let server = vless_server().await;
    let dst = UdpAddr::new("127.0.0.1", 5353);
    for (encoding, payload) in [
        (Some("xudp"), &b"vision-xudp"[..]),
        (None, &b"vision-default-xudp"[..]),
        (Some("packetaddr"), &b"vision-packetaddr"[..]),
        (Some(""), &b"vision-plain"[..]),
    ] {
        let encoding_json = match encoding {
            Some(e) => format!(r#","packet_encoding":"{e}""#),
            None => String::new(),
        };
        let engine = engine(&format!(
            r#"{{"outbounds":[{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},
                "uuid":"{VLESS_UUID}","flow":"xtls-rprx-vision"{encoding_json}}}],
                "route":{{"final":"proxy"}}}}"#
        ));
        let (src, data) = udp_round_trip(&engine, dst.clone(), payload).await;
        assert_eq!(src, dst, "encoding {encoding:?}");
        assert_eq!(data, payload, "encoding {encoding:?}");
    }
}

#[test]
fn http_tuic_udp_config_validation() {
    // version 2/3 accepted (wire tests above / ignored h3).
    option::parse(
        r#"{"outbounds":[{"type":"http","tag":"p","server":"127.0.0.1","server_port":8080,"version":2}]}"#,
    )
    .unwrap();
    option::parse(
        r#"{"outbounds":[{"type":"http","tag":"p","server":"127.0.0.1","server_port":8080,"version":3,"tls":{"enabled":true}}]}"#,
    )
    .unwrap();
    // Flattened variants: v1 takes no HTTP2 fields, v2 takes
    // no QUIC-only fields (option/http.go).
    let err = option::parse(
        r#"{"outbounds":[{"type":"http","tag":"p","server":"127.0.0.1","server_port":8080,"version":1,"stream_receive_window":1024}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("stream_receive_window"), "{err}");
    let err = option::parse(
        r#"{"outbounds":[{"type":"http","tag":"p","server":"127.0.0.1","server_port":8080,"version":2,"initial_packet_size":1300}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("initial_packet_size"), "{err}");
    // v2 + disable fallback + no TLS: HTTP/2 requires TLS.
    let err = option::parse(
        r#"{"outbounds":[{"type":"http","tag":"p","server":"127.0.0.1","server_port":8080,"version":2,"disable_version_fallback":true}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("HTTP/2 requires TLS"), "{err}");
    // TUIC udp_over_stream + udp_relay_mode conflict
    // (protocol/tuic/outbound.go).
    let err = option::parse(
        r#"{"outbounds":[{"type":"tuic","tag":"p","server":"127.0.0.1","server_port":443,
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "udp_over_stream":true,"udp_relay_mode":"native",
            "tls":{"enabled":true}}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("udp_over_stream"), "{err}");
}

// ---- Real QUIC tests (ignored, CI gated) ----

#[allow(deprecated)]
fn quic_server_config() -> (quinn::ServerConfig, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65_536));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u64(100).unwrap());
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u64(100).unwrap());
    config.transport_config(Arc::new(transport));
    (config, cert.cert.pem())
}

/// Take one UoT packet (after stripping the request header on
/// first call) and return the echo frame.
fn take_uot_packet(buf: &mut Vec<u8>, request_seen: &mut bool) -> Option<Vec<u8>> {
    if !*request_seen {
        if buf.len() < 2 {
            return None;
        }
        assert_eq!(buf[0], 0, "uot isConnect false");
        let addr_len = match buf[1] {
            1 => 7,
            4 => 19,
            3 => 1 + *buf.get(2)? as usize + 2,
            other => panic!("socksaddr family {other}"),
        };
        if buf.len() < 1 + addr_len {
            return None;
        }
        buf.drain(..1 + addr_len);
        *request_seen = true;
    }
    // AddrParser address: family 0=v4, 1=v6, 2=domain.
    let addr_len = match buf.first()? {
        0 => 7,
        1 => 19,
        2 => 1 + *buf.get(1)? as usize + 2,
        _ => return None,
    };
    if buf.len() < addr_len + 2 {
        return None;
    }
    let len = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]) as usize;
    if buf.len() < addr_len + 2 + len {
        return None;
    }
    Some(buf.drain(..addr_len + 2 + len).collect())
}

#[tokio::test]
#[ignore]
async fn tuic_udp_over_stream_real_quic() {
    udp_gate();
    let endpoint =
        quinn::Endpoint::server(quic_server_config().0, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let conn = incoming.await.unwrap();
                // Auth uni stream first (sing-quic tuic).
                let mut auth_stream = conn.accept_uni().await.unwrap();
                let mut auth = Vec::new();
                let mut chunk = [0u8; 256];
                while let Some(n) = auth_stream.read(&mut chunk).await.unwrap() {
                    auth.extend_from_slice(&chunk[..n]);
                }
                assert_eq!(auth.len(), 50);
                assert_eq!(auth[0], 5);
                assert_eq!(auth[1], 0);
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let mut header = [0u8; 2];
                        recv.read_exact(&mut header).await.unwrap();
                        assert_eq!(header, [5, 1], "tuic connect command");
                        let mut family = [0u8; 1];
                        recv.read_exact(&mut family).await.unwrap();
                        assert_eq!(family[0], 0, "fqdn family");
                        let mut len = [0u8; 1];
                        recv.read_exact(&mut len).await.unwrap();
                        let mut addr = vec![0u8; len[0] as usize + 2];
                        recv.read_exact(&mut addr).await.unwrap();
                        assert_eq!(
                            &addr[..addr.len() - 2],
                            b"sp.v2.udp-over-tcp.arpa",
                            "UoT magic destination"
                        );
                        assert_eq!(&addr[addr.len() - 2..], &[0, 0], "magic port 0");
                        let mut buf: Vec<u8> = Vec::new();
                        let mut request_seen = false;
                        let mut chunk = [0u8; 4096];
                        loop {
                            match recv.read(&mut chunk).await {
                                Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                                _ => return,
                            }
                            while let Some(packet) = take_uot_packet(&mut buf, &mut request_seen) {
                                if send.write_all(&packet).await.is_err() {
                                    return;
                                }
                            }
                        }
                    });
                }
            });
        }
    });
    let engine = engine(&format!(
        r#"{{"outbounds":[{{"type":"tuic","tag":"proxy","server":"127.0.0.1","server_port":{server},
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "udp_over_stream":true,
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true,"alpn":["h3"]}}}}],
            "route":{{"final":"proxy"}}}}"#
    ));
    let dst = UdpAddr::new("127.0.0.1", 5353);
    let (src, payload) = udp_round_trip(&engine, dst.clone(), b"tuic-uot").await;
    assert_eq!(src, dst);
    assert_eq!(payload, b"tuic-uot");
}

// Naive padding codec (protocol/naive/inbound_conn.go).
struct PaddingDecoder {
    count: usize,
    remaining: usize,
    padding: usize,
    header: Vec<u8>,
}

impl PaddingDecoder {
    fn new() -> Self {
        Self {
            count: 0,
            remaining: 0,
            padding: 0,
            header: Vec::new(),
        }
    }
    fn decode(&mut self, mut input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while !input.is_empty() {
            if self.remaining > 0 {
                let n = self.remaining.min(input.len());
                out.extend_from_slice(&input[..n]);
                self.remaining -= n;
                input = &input[n..];
            } else if self.padding > 0 {
                let n = self.padding.min(input.len());
                self.padding -= n;
                input = &input[n..];
            } else if self.count < 8 {
                let need = 3 - self.header.len();
                let n = need.min(input.len());
                self.header.extend_from_slice(&input[..n]);
                input = &input[n..];
                if self.header.len() == 3 {
                    self.remaining = u16::from_be_bytes([self.header[0], self.header[1]]) as usize;
                    self.padding = self.header[2] as usize;
                    self.header.clear();
                    self.count += 1;
                }
            } else {
                out.extend_from_slice(input);
                break;
            }
        }
        out
    }
}

fn padding_encode(count: &mut usize, data: &[u8]) -> Vec<u8> {
    if *count >= 8 {
        return data.to_vec();
    }
    *count += 1;
    let mut out = Vec::new();
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.push(7);
    out.extend_from_slice(data);
    out.resize(out.len() + 7, 0);
    out
}

async fn h3_server(naive: bool) -> (u16, String) {
    let (server_config, cert_pem) = quic_server_config();
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let conn = incoming.await.unwrap();
                let mut builder = h3::server::builder();
                builder.enable_extended_connect(true);
                builder.enable_datagram(true);
                let Ok(mut h3_conn) = builder.build(h3_quinn::Connection::new(conn)).await else {
                    return;
                };
                loop {
                    match h3_conn.accept().await {
                        Ok(Some(resolver)) => {
                            tokio::spawn(async move {
                                let Ok((request, mut stream)) = resolver.resolve_request().await
                                else {
                                    return;
                                };
                                assert_eq!(request.method(), http::Method::CONNECT);
                                let protocol = request
                                    .extensions()
                                    .get::<h3::ext::Protocol>()
                                    .map(|p| p.as_str().to_string());
                                let path = request.uri().path().to_string();
                                let authority = request.uri().authority().map(|a| a.to_string());
                                let capsule_header = request
                                    .headers()
                                    .get("capsule-protocol")
                                    .map(|v| v.to_str().unwrap().to_string());
                                let mut response = http::Response::builder().status(200);
                                if naive {
                                    assert!(
                                        authority
                                            .as_deref()
                                            .is_some_and(|a| a.contains("udp-over-tcp")),
                                        "naive UoT magic authority: {authority:?}"
                                    );
                                    response = response.header("padding", "x".repeat(40));
                                }
                                if stream
                                    .send_response(response.body(()).unwrap())
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                if naive {
                                    let mut decoder = PaddingDecoder::new();
                                    let mut encode_count = 0usize;
                                    let mut buf: Vec<u8> = Vec::new();
                                    let mut request_seen = false;
                                    loop {
                                        match stream.recv_data().await {
                                            Ok(Some(data)) => {
                                                use bytes::Buf as _;
                                                let decoded = decoder.decode(data.chunk());
                                                buf.extend_from_slice(&decoded);
                                            }
                                            _ => return,
                                        }
                                        while let Some(packet) =
                                            take_uot_packet(&mut buf, &mut request_seen)
                                        {
                                            let encoded =
                                                padding_encode(&mut encode_count, &packet);
                                            if stream
                                                .send_data(bytes::Bytes::from(encoded))
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                } else if protocol.as_deref() == Some("connect-udp") {
                                    assert_eq!(path, "/.well-known/masque/udp/127.0.0.1/5353/");
                                    assert_eq!(capsule_header.as_deref(), Some("?1"));
                                    let mut buf: Vec<u8> = Vec::new();
                                    loop {
                                        match stream.recv_data().await {
                                            Ok(Some(data)) => {
                                                use bytes::Buf as _;
                                                buf.extend_from_slice(data.chunk());
                                            }
                                            _ => return,
                                        }
                                        while let Some(payload) = take_capsule(&mut buf) {
                                            if stream
                                                .send_data(bytes::Bytes::from(capsule(&payload)))
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                } else {
                                    // Plain CONNECT echo.
                                    loop {
                                        match stream.recv_data().await {
                                            Ok(Some(data)) => {
                                                use bytes::Buf as _;
                                                let chunk =
                                                    bytes::Bytes::copy_from_slice(data.chunk());
                                                if stream.send_data(chunk).await.is_err() {
                                                    return;
                                                }
                                            }
                                            _ => return,
                                        }
                                    }
                                }
                            });
                        }
                        _ => return,
                    }
                }
            });
        }
    });
    (port, cert_pem)
}

#[tokio::test]
#[ignore]
async fn naive_quic_udp_over_tcp_real_quic() {
    udp_gate();
    let (server, cert_pem) = h3_server(true).await;
    let engine = engine(&format!(
        r#"{{"outbounds":[{{"type":"naive","tag":"proxy","server":"127.0.0.1","server_port":{server},
            "username":"user","password":"pass","quic":true,
            "udp_over_tcp":{{"enabled":true,"version":2}},
            "tls":{{"enabled":true,"server_name":"localhost","certificate":{}}}}}],
            "route":{{"final":"proxy"}}}}"#,
        serde_json::to_string(&cert_pem).unwrap()
    ));
    let dst = UdpAddr::new("127.0.0.1", 5353);
    let (src, payload) = udp_round_trip(&engine, dst.clone(), b"naive-h3-uot").await;
    assert_eq!(src, dst);
    assert_eq!(payload, b"naive-h3-uot");
}

#[tokio::test]
#[ignore]
async fn http_v3_connect_and_connect_udp_real_quic() {
    udp_gate();
    let echo = echo_server().await;
    let (server, _cert_pem) = h3_server(false).await;
    let (engine, mixed) = run_config(format!(
        r#"{{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":3,
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello http3").await,
        b"hello http3"
    );
    let dst = UdpAddr::new("127.0.0.1", 5353);
    let (src, payload) = udp_round_trip(&engine, dst.clone(), b"h3-capsule").await;
    assert_eq!(src, dst);
    assert_eq!(payload, b"h3-capsule");
}

#[tokio::test]
#[ignore]
async fn http_v3_connect_udp_fast_open_real_quic() {
    // option/simple.go udp_fast_open (reF1nd cc94b322):
    // CONNECT-UDP returns once HEADERS are sent (after peer
    // SETTINGS), response verified asynchronously; the
    // first datagram must still round-trip.
    udp_gate();
    let echo = echo_server().await;
    let _ = echo;
    let (server, _cert_pem) = h3_server(false).await;
    let (engine, _mixed) = run_config(format!(
        r#"{{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":3,
            "udp_fast_open":true,
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    let dst = UdpAddr::new("127.0.0.1", 5353);
    let (src, payload) = udp_round_trip(&engine, dst.clone(), b"h3-fast-open").await;
    assert_eq!(src, dst);
    assert_eq!(payload, b"h3-fast-open");
}
