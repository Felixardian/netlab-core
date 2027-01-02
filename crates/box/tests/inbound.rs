//! Server inbound real-chain tests: own client outbound ->
//! own server inbound -> echo, plus sniff/route-options and
//! DNS evaluate/respond/route-options/ECS/reverse_mapping.
//! QUIC tests are UDP-gated (CI mandatory step).

use singbox::dns::{Message, Record, TYPE_A};
use singbox::Engine;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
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

async fn start(json: &str) -> (Arc<Engine>, HashMap<String, SocketAddr>) {
    let options = option::parse(json).unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    (engine, addrs)
}

/// Client engine: mixed inbound + one outbound, final route.
async fn client(outbound_json: String) -> (Arc<Engine>, SocketAddr) {
    let json = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{outbound_json},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let (engine, addrs) = start(&json).await;
    (engine, addrs["in"])
}

async fn socks5_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target.ip() {
        IpAddr::V4(ip) => req.extend_from_slice(&ip.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    stream.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_exact(&mut got),
    )
    .await
    .expect("echo timeout")
    .unwrap();
    got
}

/// Socks connect must fail (error reply or close), not echo.
async fn socks5_must_fail(proxy: SocketAddr, target: SocketAddr) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target.ip() {
        IpAddr::V4(ip) => req.extend_from_slice(&ip.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_exact(&mut head),
    )
    .await
    {
        Ok(Ok(_)) if head[1] != 0x00 => return,
        Ok(Err(_)) => return,
        Err(_) => panic!("connect neither succeeded nor failed in 10s"),
        _ => {}
    }
    // Lazy dial: socks success may precede server auth; the
    // echo must still fail.
    stream.write_all(b"must-not-echo").await.unwrap();
    let mut got = [0u8; 13];
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_exact(&mut got),
    )
    .await
    {
        Ok(Ok(_)) => assert_ne!(&got, b"must-not-echo", "wrong credentials echoed"),
        Ok(Err(_)) => {}
        Err(_) => {}
    }
}

fn cert_json() -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let cert_lines: Vec<&str> = cert_pem.lines().collect();
    let key_lines: Vec<&str> = key_pem.lines().collect();
    (
        serde_json::to_string(&cert_lines).unwrap(),
        serde_json::to_string(&key_lines).unwrap(),
    )
}

fn tls_inbound_json() -> String {
    let (cert, key) = cert_json();
    format!(r#"{{"enabled":true,"server_name":"localhost","certificate":{cert},"key":{key}}}"#)
}

/// Inbound TLS JSON + client certificate JSON (naive outbound
/// rejects insecure, needs the cert pinned).
fn tls_pair_json() -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let cert_lines: Vec<&str> = cert_pem.lines().collect();
    let key_lines: Vec<&str> = key_pem.lines().collect();
    let inbound = format!(
        r#"{{"enabled":true,"server_name":"localhost","certificate":{},"key":{}}}"#,
        serde_json::to_string(&cert_lines).unwrap(),
        serde_json::to_string(&key_lines).unwrap()
    );
    let client_cert = serde_json::to_string(&vec![cert_pem]).unwrap();
    (inbound, client_cert)
}

const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";
const UUID2: &str = "123e4567-e89b-12d3-a456-426614174001";

#[tokio::test]
async fn socks_http_direct_inbounds() {
    let echo = echo_server().await;
    let (_engine, addrs) = start(&format!(
        r#"{{"inbounds":[
              {{"type":"socks","tag":"socks-in","listen":"127.0.0.1","listen_port":0,
                "users":[{{"username":"u","password":"p"}}]}},
              {{"type":"http","tag":"http-in","listen":"127.0.0.1","listen_port":0}},
              {{"type":"direct","tag":"direct-in","listen":"127.0.0.1","listen_port":0,
                "network":["tcp"],"override_address":"127.0.0.1","override_port":{}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        echo.port()
    ))
    .await;
    // socks with auth
    let mut stream = TcpStream::connect(addrs["socks-in"]).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x02]);
    stream
        .write_all(&[0x01, 0x01, b'u', 0x01, b'p'])
        .await
        .unwrap();
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x01, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00);
    stream.write_all(b"socks-in").await.unwrap();
    let mut got = [0u8; 8];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"socks-in");
    // http CONNECT
    let mut stream = TcpStream::connect(addrs["http-in"]).await.unwrap();
    stream
        .write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut resp = [0u8; 39];
    stream.read_exact(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("200"));
    stream.write_all(b"http-in").await.unwrap();
    let mut got = [0u8; 7];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"http-in");
    // direct override
    let mut stream = TcpStream::connect(addrs["direct-in"]).await.unwrap();
    stream.write_all(b"direct-in").await.unwrap();
    let mut got = [0u8; 9];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"direct-in");
}

#[tokio::test]
async fn shadowsocks_server_chain_and_wrong_password() {
    let echo = echo_server().await;
    for (method, password) in [
        ("aes-128-gcm", "secret"),
        ("chacha20-ietf-poly1305", "secret"),
        ("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="),
        ("none", ""),
    ] {
        let (_server, addrs) = start(&format!(
            r#"{{"inbounds":[{{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1",
                  "listen_port":0,"network":["tcp"],"method":"{method}","password":"{password}"}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        ))
        .await;
        let port = addrs["ss-in"].port();
        let (_client, proxy) = client(format!(
            r#"{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "method":"{method}","password":"{password}"}}"#
        ))
        .await;
        assert_eq!(
            socks5_echo(proxy, echo, b"hello ss server").await,
            b"hello ss server",
            "method {method}"
        );
        if method != "none" {
            let wrong = if method.starts_with("2022") {
                "AAAAAAAAAAAAAAAAAAAAAQ=="
            } else {
                "wrong"
            };
            let (_client, proxy) = client(format!(
                r#"{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{port},
                    "method":"{method}","password":"{wrong}"}}"#
            ))
            .await;
            socks5_must_fail(proxy, echo).await;
        }
    }
}

#[tokio::test]
async fn vless_server_chain_vision_and_wrong_uuid() {
    let echo = echo_server().await;
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"vless","tag":"vless-in","listen":"127.0.0.1","listen_port":0,
              "users":[{{"name":"alice","uuid":"{UUID}","flow":"xtls-rprx-vision"}}]}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    ))
    .await;
    let port = addrs["vless-in"].port();
    let (_client, proxy) = client(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "uuid":"{UUID}","flow":"xtls-rprx-vision"}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(proxy, echo, b"hello vless vision").await,
        b"hello vless vision"
    );
    let (_client, proxy) = client(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "uuid":"{UUID2}"}}"#
    ))
    .await;
    socks5_must_fail(proxy, echo).await;
}

#[tokio::test]
async fn trojan_server_chain_and_wrong_password() {
    let echo = echo_server().await;
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"trojan","tag":"trojan-in","listen":"127.0.0.1","listen_port":0,
              "users":[{{"name":"alice","password":"secret"}}],"tls":{}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        tls_inbound_json()
    ))
    .await;
    let port = addrs["trojan-in"].port();
    let (_client, proxy) = client(format!(
        r#"{{"type":"trojan","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "password":"secret","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(proxy, echo, b"hello trojan server").await,
        b"hello trojan server"
    );
    let (_client, proxy) = client(format!(
        r#"{{"type":"trojan","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "password":"wrong","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    socks5_must_fail(proxy, echo).await;
}

#[tokio::test]
async fn vmess_server_chain_and_wrong_uuid() {
    let echo = echo_server().await;
    for alter_id in [0, 1] {
        let (_server, addrs) = start(&format!(
            r#"{{"inbounds":[{{"type":"vmess","tag":"vmess-in","listen":"127.0.0.1","listen_port":0,
                  "users":[{{"name":"alice","uuid":"{UUID}","alterId":{alter_id}}}]}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        ))
        .await;
        let port = addrs["vmess-in"].port();
        let (_client, proxy) = client(format!(
            r#"{{"type":"vmess","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "uuid":"{UUID}","alter_id":{alter_id},"security":"aes-128-gcm"}}"#
        ))
        .await;
        assert_eq!(
            socks5_echo(proxy, echo, b"hello vmess server").await,
            b"hello vmess server",
            "alter_id {alter_id}"
        );
        let (_client, proxy) = client(format!(
            r#"{{"type":"vmess","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "uuid":"{UUID2}","alter_id":{alter_id},"security":"aes-128-gcm"}}"#
        ))
        .await;
        socks5_must_fail(proxy, echo).await;
    }
}

#[tokio::test]
async fn anytls_server_chain_and_wrong_password() {
    let echo = echo_server().await;
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"anytls","tag":"anytls-in","listen":"127.0.0.1","listen_port":0,
              "users":[{{"name":"alice","password":"secret"}}],"tls":{}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        tls_inbound_json()
    ))
    .await;
    let port = addrs["anytls-in"].port();
    let (_client, proxy) = client(format!(
        r#"{{"type":"anytls","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "password":"secret","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(proxy, echo, b"hello anytls server").await,
        b"hello anytls server"
    );
    let (_client, proxy) = client(format!(
        r#"{{"type":"anytls","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "password":"wrong","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    socks5_must_fail(proxy, echo).await;
}

#[tokio::test]
async fn naive_h2_server_chain_and_wrong_password() {
    let echo = echo_server().await;
    let (tls_in, client_cert) = tls_pair_json();
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"naive","tag":"naive-in","listen":"127.0.0.1","listen_port":0,
              "network":["tcp"],"users":[{{"username":"user","password":"pass"}}],"tls":{tls_in}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    ))
    .await;
    let port = addrs["naive-in"].port();
    let (_client, proxy) = client(format!(
        r#"{{"type":"naive","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "username":"user","password":"pass",
            "tls":{{"enabled":true,"server_name":"localhost","certificate":{client_cert}}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(proxy, echo, b"hello naive server").await,
        b"hello naive server"
    );
    let (_client, proxy) = client(format!(
        r#"{{"type":"naive","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "username":"user","password":"wrong",
            "tls":{{"enabled":true,"server_name":"localhost","certificate":{client_cert}}}}}"#
    ))
    .await;
    socks5_must_fail(proxy, echo).await;
}

/// TLS handshake server for shadowtls handshake forwarding.
#[allow(deprecated)]
async fn tls_handshake_server() -> u16 {
    tls_handshake_server_tls(false).await
}

async fn tls_handshake_server_tls(tls12_only: bool) -> u16 {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 4096];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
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
async fn shadowtls_v2_detour_to_shadowsocks_chain() {
    let echo = echo_server().await;
    let handshake_port = tls_handshake_server().await;
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[
              {{"type":"shadowtls","tag":"stls-in","listen":"127.0.0.1","listen_port":0,
                "version":2,"password":"secret","detour":"ss-in",
                "handshake":{{"server":"127.0.0.1","server_port":{handshake_port}}}}},
              {{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","listen_port":0,
                "network":["tcp"],"method":"aes-128-gcm","password":"ss-secret"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    ))
    .await;
    let port = addrs["stls-in"].port();
    let json = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[
              {{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "method":"aes-128-gcm","password":"ss-secret","detour":"stls-out"}},
              {{"type":"shadowtls","tag":"stls-out","server":"127.0.0.1","server_port":{port},
                "version":2,"password":"secret",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}},
              {{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let (_client, addrs) = start(&json).await;
    assert_eq!(
        socks5_echo(addrs["in"], echo, b"hello shadowtls server").await,
        b"hello shadowtls server"
    );
}

#[tokio::test]
async fn sniff_http_host_and_tls_sni_domain_route() {
    let echo = echo_server().await;
    let (_engine, addrs) = start(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"}],
            "route":{"rules":[
              {"action":"sniff"},
              {"domain":"example.com","action":"route","outbound":"direct"}],
              "final":"block"}}"#,
    )
    .await;
    let proxy = addrs["in"];
    // HTTP Host sniff -> direct -> echo replies the request.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00);
    let http = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    stream.write_all(http).await.unwrap();
    let mut got = vec![0u8; http.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_exact(&mut got),
    )
    .await
    .expect("sniff http echo timeout")
    .unwrap();
    assert_eq!(got, http);
    // Other host -> final block.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    stream.read_exact(&mut resp).await.unwrap();
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    // Official: socks success reply precedes sniff+route; the
    // block then closes without echoing.
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00);
    let http = b"GET / HTTP/1.1\r\nHost: other.com\r\n\r\n";
    stream.write_all(http).await.unwrap();
    let mut got = vec![0u8; http.len()];
    match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_exact(&mut got),
    )
    .await
    {
        Ok(Ok(_)) => assert_ne!(got, http),
        Ok(Err(_)) => {}
        Err(_) => panic!("blocked sniff connection hung"),
    }
}

#[tokio::test]
async fn route_options_override_address() {
    let echo = echo_server().await;
    let (_engine, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"rules":[
              {{"action":"route-options","override_address":"127.0.0.1","override_port":{}}}],
              "final":"direct"}}}}"#,
        echo.port()
    ))
    .await;
    let bogus: SocketAddr = "10.255.255.1:1234".parse().unwrap();
    assert_eq!(
        socks5_echo(addrs["in"], bogus, b"override").await,
        b"override"
    );
}

#[tokio::test]
async fn unimplemented_inbounds_listed_at_startup() {
    // tailcat is implemented: a malformed private_key
    // fails startup explicitly (NewTailcatInbound).
    let options = option::parse(
        r#"{"inbounds":[
              {"type":"tailcat","tag":"tailcat","private_key":"k",
               "derp_servers":["127.0.0.1"]}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    let err = engine.start_inbounds().await.unwrap_err().to_string();
    assert!(err.contains("tailcat"), "{err}");
    assert!(err.contains("private_key"), "{err}");
    // cloudflared is implemented: a malformed token fails
    // startup explicitly, a well-formed token starts (edge
    // connection retries in the background; no real
    // Cloudflare edge is contacted by this test beyond DNS
    // / dial attempts that fail or hang in the sandbox).
    let options = option::parse(
        r#"{"inbounds":[
              {"type":"cloudflared","tag":"cf","token":"x"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    let err = engine.start_inbounds().await.unwrap_err().to_string();
    assert!(err.contains("cf"), "{err}");
    assert!(err.contains("token"), "{err}");
    let options = option::parse(
        r#"{"inbounds":[
              {"type":"cloudflared","tag":"cf","ha_connections":1,
               "protocol":"http2",
               "control_dialer":{"bind_interface":"nonexistent-iface-xyz"},
               "token":"eyJhIjogImFjY291bnQxMjMiLCAidCI6ICIxMjNlNDU2Ny1lODliLTEyZDMtYTQ1Ni00MjY2MTQxNzQwMDAiLCAicyI6ICJCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjPSJ9"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    assert!(!addrs.contains_key("cf"), "{addrs:?}");
    // ebpf inbound was removed: explicit parse error, not a
    // startup-listed unimplemented inbound.
    let removed = option::parse(r#"{"inbounds":[{"type":"ebpf","tag":"ebpf"}]}"#)
        .unwrap_err()
        .to_string();
    assert!(removed.contains("ebpf inbound was removed"), "{removed}");
}

/// Fake TCP DNS upstream: answer depends on name; captures ECS.
async fn fake_dns(
    answers: Vec<(&'static str, Ipv4Addr)>,
    captured: Arc<Mutex<Vec<Message>>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let answers = answers.clone();
            let captured = captured.clone();
            tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        break;
                    }
                    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                    if stream.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let query = Message::decode(&buf).unwrap();
                    captured.lock().unwrap().push(query.clone());
                    let mut resp = query.response_to(0);
                    if query.questions[0].qtype == TYPE_A {
                        let ip = answers
                            .iter()
                            .find(|(name, _)| *name == query.questions[0].name)
                            .map(|(_, ip)| *ip)
                            .unwrap_or(Ipv4Addr::new(9, 9, 9, 9));
                        resp.answers
                            .push(Record::a(&query.questions[0].name, 300, ip));
                    }
                    let payload = resp.encode();
                    if stream
                        .write_all(&(payload.len() as u16).to_be_bytes())
                        .await
                        .is_err()
                        || stream.write_all(&payload).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn dns_evaluate_respond_route_options_ecs() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let fake1 = fake_dns(
        vec![("match.test", Ipv4Addr::new(1, 2, 3, 4))],
        captured.clone(),
    )
    .await;
    let fake2 = fake_dns(vec![], captured.clone()).await;
    let (engine, _addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "dns":{{"servers":[
                {{"type":"tcp","tag":"fake1","server":"127.0.0.1","server_port":{}}},
                {{"type":"tcp","tag":"fake2","server":"127.0.0.1","server_port":{}}}] ,
              "rules":[
                {{"action":"route-options","client_subnet":"203.0.113.0/24"}},
                {{"action":"evaluate","server":"fake1"}},
                {{"match_response":true,"ip_cidr":"1.2.3.0/24","action":"respond"}}],
              "final":"fake2"}},
            "route":{{"default_domain_resolver":"fake2"}}}}"#,
        fake1.port(),
        fake2.port()
    ))
    .await;
    // match.test evaluates to 1.2.3.4 -> ip_cidr matches -> respond.
    let resp = engine
        .dns_exchange(&Message::query(1, "match.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(
        resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
    );
    // ECS option reached the upstream.
    let queries = captured.lock().unwrap().clone();
    assert!(
        queries.iter().any(|q| q
            .edns
            .as_ref()
            .is_some_and(|e| e.options.iter().any(|(code, _)| *code == 8))),
        "no ECS option captured: {queries:?}"
    );
    // other.test evaluates to 9.9.9.9 -> no match -> final fake2.
    let resp = engine
        .dns_exchange(&Message::query(2, "other.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(
        resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)))
    );
    // respond without a preceding evaluate is rejected at
    // config validation (dns/router.go
    // validateLegacyDNSModeDisabledRules), not at exchange
    // time; likewise ip_cidr without match_response above
    // would be a legacy address filter, which evaluate/
    // respond disable.
    let err = option::parse(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "dns":{"servers":[{"type":"local","tag":"local"}],
                   "rules":[{"action":"respond"}],"final":"local"}}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("response-based matching requires a preceding evaluate action"),
        "{err}"
    );
}

#[tokio::test]
async fn dns_reverse_mapping_domain_route() {
    let echo = echo_server().await;
    let captured = Arc::new(Mutex::new(Vec::new()));
    let fake = fake_dns(vec![("example.com", Ipv4Addr::new(127, 0, 0, 1))], captured).await;
    let (engine, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"block","tag":"block"}}],
            "route":{{"rules":[{{"domain":"example.com","action":"route","outbound":"block"}}],
                      "final":"direct"}},
            "dns":{{"reverse_mapping":true,
                    "servers":[{{"type":"tcp","tag":"fake","server":"127.0.0.1","server_port":{}}}] ,
                    "final":"fake"}}}}"#,
        fake.port()
    ))
    .await;
    // Before any DNS query, dialing the IP goes direct.
    assert_eq!(socks5_echo(addrs["in"], echo, b"before").await, b"before");
    let resp = engine
        .dns_exchange(&Message::query(1, "example.com", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(
        resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    // After reverse_mapping records 127.0.0.1 -> example.com,
    // the domain rule blocks the same dial.
    socks5_must_fail(addrs["in"], echo).await;
}

fn require_udp() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
}

#[tokio::test]
#[ignore]
async fn hysteria2_tuic_naive_h3_server_chains() {
    require_udp();
    let echo = echo_server().await;
    // hysteria2 (with salamander obfs)
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"hysteria2","tag":"hy2-in","listen":"127.0.0.1","listen_port":0,
              "up_mbps":100,"down_mbps":100,
              "obfs":{{"type":"salamander","password":"obfs-secret"}},
              "users":[{{"name":"alice","password":"secret"}}],"tls":{}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        tls_inbound_json()
    ))
    .await;
    let port = addrs["hy2-in"].port();
    let (_client, proxy) = client(format!(
        r#"{{"type":"hysteria2","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "up_mbps":100,"down_mbps":100,
            "obfs":{{"type":"salamander","password":"obfs-secret"}},
            "password":"secret",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(proxy, echo, b"hello hy2 server").await,
        b"hello hy2 server"
    );
    let (_client, proxy) = client(format!(
        r#"{{"type":"hysteria2","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "obfs":{{"type":"salamander","password":"obfs-secret"}},
            "password":"wrong",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    socks5_must_fail(proxy, echo).await;
    // tuic
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"tuic","tag":"tuic-in","listen":"127.0.0.1","listen_port":0,
              "users":[{{"name":"alice","uuid":"{UUID}","password":"secret"}}],
              "congestion_control":"bbr","tls":{}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        tls_inbound_json()
    ))
    .await;
    let port = addrs["tuic-in"].port();
    let (_client, proxy) = client(format!(
        r#"{{"type":"tuic","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "uuid":"{UUID}","password":"secret","congestion_control":"bbr",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true,"alpn":["h3"]}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(proxy, echo, b"hello tuic server").await,
        b"hello tuic server"
    );
    // naive h3 (network udp)
    let (tls_in, client_cert) = tls_pair_json();
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"naive","tag":"naive-in","listen":"127.0.0.1","listen_port":0,
              "network":["udp"],"users":[{{"username":"user","password":"pass"}}],"tls":{tls_in}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    ))
    .await;
    let port = addrs["naive-in"].port();
    let (_client, proxy) = client(format!(
        r#"{{"type":"naive","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "username":"user","password":"pass","quic":true,
            "tls":{{"enabled":true,"server_name":"localhost","certificate":{client_cert}}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(proxy, echo, b"hello naive h3 server").await,
        b"hello naive h3 server"
    );
}

#[tokio::test]
#[ignore]
#[allow(deprecated)]
async fn dns_quic_h3_mock_chains() {
    require_udp();
    // Mock DoQ + DoH3 servers on quinn endpoints.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let make_endpoint = |alpn: &[u8]| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .unwrap();
        config.alpn_protocols = vec![alpn.to_vec()];
        config.max_early_data_size = u32::MAX;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(config)).unwrap();
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap()
    };
    // DoQ mock
    let endpoint = make_endpoint(b"doq");
    let doq_port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let mut len = [0u8; 2];
                        if recv.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                        if recv.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        let query = Message::decode(&buf).unwrap();
                        let mut resp = query.response_to(0);
                        resp.answers.push(Record::a(
                            &query.questions[0].name,
                            300,
                            Ipv4Addr::new(1, 1, 1, 1),
                        ));
                        let payload = resp.encode();
                        let _ = send.write_all(&(payload.len() as u16).to_be_bytes()).await;
                        let _ = send.write_all(&payload).await;
                        let _ = send.finish();
                    });
                }
            });
        }
    });
    // DoH3 mock
    let endpoint = make_endpoint(b"h3");
    let doh3_port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) =
                    h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                        .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((_request, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut raw = Vec::new();
                        while let Ok(Some(chunk)) = stream.recv_data().await {
                            use bytes::Buf;
                            raw.extend_from_slice(chunk.chunk());
                        }
                        let query = Message::decode(&raw).unwrap();
                        let mut resp = query.response_to(0);
                        resp.answers.push(Record::a(
                            &query.questions[0].name,
                            300,
                            Ipv4Addr::new(8, 8, 8, 8),
                        ));
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(())
                            .unwrap();
                        let _ = stream.send_response(response).await;
                        let _ = stream.send_data(bytes::Bytes::from(resp.encode())).await;
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });
    let (engine, _addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "dns":{{"servers":[
                {{"type":"quic","tag":"doq","server":"127.0.0.1","server_port":{doq_port},
                  "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}},
                {{"type":"h3","tag":"doh3","server":"127.0.0.1","server_port":{doh3_port},
                  "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}],
              "rules":[
                {{"domain_suffix":"doq.test","action":"route","server":"doq"}},
                {{"domain_suffix":"doh3.test","action":"route","server":"doh3"}}],
              "final":"doq"}},
            "route":{{"default_domain_resolver":"doq"}}}}"#
    ))
    .await;
    let resp = engine
        .dns_exchange(&Message::query(1, "a.doq.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(
        resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
    );
    let resp = engine
        .dns_exchange(&Message::query(2, "a.doh3.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(
        resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
    );
}

#[tokio::test]
async fn shadowtls_v1_and_v3_detour_to_shadowsocks_chain() {
    for version in [1, 3] {
        let echo = echo_server().await;
        let handshake_port = tls_handshake_server().await;
        let (_server, addrs) = start(&format!(
            r#"{{"inbounds":[
              {{"type":"shadowtls","tag":"stls-in","listen":"127.0.0.1","listen_port":0,
                "version":{version},"password":"secret","detour":"ss-in",
                "handshake":{{"server":"127.0.0.1","server_port":{handshake_port}}}}},
              {{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","listen_port":0,
                "network":["tcp"],"method":"aes-128-gcm","password":"ss-secret"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        ))
        .await;
        let port = addrs["stls-in"].port();
        let json = format!(
            r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[
              {{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "method":"aes-128-gcm","password":"ss-secret","detour":"stls-out"}},
              {{"type":"shadowtls","tag":"stls-out","server":"127.0.0.1","server_port":{port},
                "version":{version},"password":"secret",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}},
              {{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
        );
        let (_client, addrs) = start(&json).await;
        assert_eq!(
            socks5_echo(addrs["in"], echo, b"hello shadowtls v1v3").await,
            b"hello shadowtls v1v3",
            "shadowtls version {version}"
        );
    }
}

#[tokio::test]
async fn shadowtls_v3_tls12_chain_and_strict_mode() {
    // (camouflage TLS 1.2-only, strict_mode, chain works):
    // non-strict tolerates TLS 1.2 camouflage; strict relays
    // plainly to the camouflage server so the proxy chain must
    // fail; strict with TLS 1.3 camouflage works.
    for (tls12_only, strict, works) in [
        (true, false, true),
        (true, true, false),
        (false, true, true),
    ] {
        let echo = echo_server().await;
        let handshake_port = tls_handshake_server_tls(tls12_only).await;
        let (_server, addrs) = start(&format!(
            r#"{{"inbounds":[
              {{"type":"shadowtls","tag":"stls-in","listen":"127.0.0.1","listen_port":0,
                "version":3,"password":"secret","strict_mode":{strict},"detour":"ss-in",
                "handshake":{{"server":"127.0.0.1","server_port":{handshake_port}}}}},
              {{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","listen_port":0,
                "network":["tcp"],"method":"aes-128-gcm","password":"ss-secret"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        ))
        .await;
        let port = addrs["stls-in"].port();
        let json = format!(
            r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[
              {{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "method":"aes-128-gcm","password":"ss-secret","detour":"stls-out"}},
              {{"type":"shadowtls","tag":"stls-out","server":"127.0.0.1","server_port":{port},
                "version":3,"password":"secret",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}},
              {{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
        );
        let (_client, addrs) = start(&json).await;
        if works {
            assert_eq!(
                socks5_echo(addrs["in"], echo, b"hello shadowtls v3 strict").await,
                b"hello shadowtls v3 strict",
                "tls12_only={tls12_only} strict={strict}"
            );
        } else {
            socks5_must_fail(addrs["in"], echo).await;
        }
    }
}

#[tokio::test]
#[ignore]
async fn hysteria2_detour_over_shadowsocks_udp_relay() {
    require_udp();
    let echo = echo_server().await;
    // SS UDP and TCP share listen_port; ephemeral binds would
    // diverge, so pin a free port.
    let ss_port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[
              {{"type":"hysteria2","tag":"hy2-in","listen":"127.0.0.1","listen_port":0,
                "up_mbps":100,"down_mbps":100,
                "users":[{{"name":"alice","password":"secret"}}],"tls":{}}},
              {{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","listen_port":{ss_port},
                "method":"aes-128-gcm","password":"ss-secret"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        tls_inbound_json()
    ))
    .await;
    let hy2_port = addrs["hy2-in"].port();
    let (_client, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[
              {{"type":"hysteria2","tag":"proxy","server":"127.0.0.1","server_port":{hy2_port},
                "up_mbps":100,"down_mbps":100,"password":"secret","detour":"ss-out",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}},
              {{"type":"shadowsocks","tag":"ss-out","server":"127.0.0.1","server_port":{ss_port},
                "method":"aes-128-gcm","password":"ss-secret"}},
              {{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    ))
    .await;
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        socks5_echo(addrs["in"], echo, b"hello hy2 detour"),
    )
    .await
    .expect("hy2 detour echo timed out");
    assert_eq!(reply, b"hello hy2 detour");
}

#[tokio::test]
async fn tproxy_unprivileged_start_error_names_inbound() {
    // Regression (mixed+tproxy debug config, no tun): startup
    // died with a bare "Operation not permitted (os error 1)"
    // and no indication the tproxy inbound was the cause.
    // IP_TRANSPARENT needs CAP_NET_ADMIN; in a privileged
    // environment the bind succeeds and there is nothing to
    // assert.
    let options = option::parse(
        r#"{"inbounds":[
              {"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0},
              {"type":"tproxy","tag":"tproxy-in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    if let Err(error) = engine.start_inbounds().await {
        let text = error.to_string();
        assert!(text.contains("tproxy-in"), "{text}");
        assert!(text.contains("tproxy"), "{text}");
        assert!(text.contains("CAP_NET_ADMIN"), "{text}");
    }
}

/// Snell v5 http obfs server (option/snell.go: v5 server and
/// v4/v5 client obfs enum is none/http; tls obfs is v1-v3
/// client only): own v4/v5 http obfs client -> own v5 http
/// obfs inbound -> echo, large payload, a second dial on the
/// reuse session, and UDP-over-TCP through the same obfs.
#[tokio::test]
async fn snell_v5_http_obfs_server_chain() {
    let echo = echo_server().await;
    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await else {
                return;
            };
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });
    let psk = "snell-psk-123456";
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"snell","tag":"snell-in","listen":"127.0.0.1",
              "listen_port":0,"version":5,"psk":"{psk}","obfs_mode":"http"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    ))
    .await;
    let port = addrs["snell-in"].port();
    for version in [4, 5] {
        let (client_engine, proxy) = client(format!(
            r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "version":{version},"psk":"{psk}","reuse":true,
                "obfs_mode":"http","obfs_host":"obfs.example"}}"#
        ))
        .await;
        let payload: Vec<u8> = (0..40_000usize).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            socks5_echo(proxy, echo, &payload).await,
            payload,
            "snell v{version} http obfs large echo"
        );
        assert_eq!(
            socks5_echo(proxy, echo, b"snell-http-obfs-reuse").await,
            b"snell-http-obfs-reuse",
            "snell v{version} http obfs reuse echo"
        );
        if version == 4 {
            // UDP-over-TCP records inside the http obfs stream
            // (v5 client UDP would take the QUIC-proxy path).
            let dst = singbox::udp::UdpAddr::new("127.0.0.1".to_string(), udp_echo_addr.port());
            let target = singbox::Target {
                host: dst.host.clone(),
                port: dst.port,
                network: "udp".into(),
                inbound: "in".into(),
                meta: Default::default(),
            };
            let conn = client_engine.listen_packet(&target).await.unwrap();
            conn.send_to(b"snell-http-obfs-udp", &dst).await.unwrap();
            let (src, data) =
                tokio::time::timeout(std::time::Duration::from_secs(30), conn.recv_from())
                    .await
                    .expect("snell http obfs udp timeout")
                    .unwrap();
            assert_eq!(src.port, udp_echo_addr.port());
            assert_eq!(data, b"snell-http-obfs-udp");
        }
    }
    // tls obfs on v5 server / v4-v5 client, unknown obfs
    // modes and v6 obfs stay explicit errors (option/snell.go).
    assert!(option::parse(
        r#"{"inbounds":[{"type":"snell","tag":"in","listen":"127.0.0.1","listen_port":0,
             "version":5,"psk":"x","obfs_mode":"tls"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#
    )
    .is_err());
    for json in [
        r#"{"inbounds":[{"type":"snell","tag":"in","listen":"127.0.0.1","listen_port":0,
             "version":5,"psk":"x","obfs_mode":"bogus"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        r#"{"inbounds":[{"type":"snell","tag":"in","listen":"127.0.0.1","listen_port":0,
             "version":6,"psk":"snell-psk-123456","mode":"unshaped","obfs_mode":"tls"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    ] {
        assert!(option::parse(json).is_err(), "must reject: {json}");
    }
}

/// Snell v6 default (shaped) mode: own shaped client ->
/// own shaped inbound -> echo, large payload across many
/// shaped records and a second dial on the reuse session.
/// Official interop is the
/// snell-shaped matrix case (scripts/interop/run_matrix.py).
#[tokio::test]
async fn snell_v6_shaped_server_chain() {
    let echo = echo_server().await;
    let psk = "snell-psk-123456";
    // No mode field: official default is shaped on both ends.
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"snell","tag":"snell-in","listen":"127.0.0.1",
              "listen_port":0,"version":6,"psk":"{psk}"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    ))
    .await;
    let port = addrs["snell-in"].port();
    let (_client_engine, proxy) = client(format!(
        r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "version":6,"psk":"{psk}","reuse":true}}"#
    ))
    .await;
    let payload: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        socks5_echo(proxy, echo, &payload).await,
        payload,
        "snell v6 shaped large echo"
    );
    assert_eq!(
        socks5_echo(proxy, echo, b"snell-shaped-reuse").await,
        b"snell-shaped-reuse",
        "snell v6 shaped reuse echo"
    );
    // psk multi-user: shaped (default) and unshaped parse
    // (per-user trial decryption); unsafe-raw has no PSK
    // material on the wire and stays an explicit parse
    // error.
    for (mode, ok) in [
        ("", true),
        ("default", true),
        ("unsafe-raw", false),
        ("unshaped", true),
    ] {
        let mode_field = if mode.is_empty() {
            String::new()
        } else {
            format!(r#","mode":"{mode}""#)
        };
        let json = format!(
            r#"{{"inbounds":[{{"type":"snell","tag":"in","listen":"127.0.0.1","listen_port":0,
                 "version":6{mode_field},"multi_user_authentication":"psk",
                 "users":[{{"name":"u","psk":"user-psk-123456"}}]}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        );
        assert_eq!(option::parse(&json).is_ok(), ok, "mode {mode:?}");
    }
    // Unknown v6 mode stays an explicit parse error.
    assert!(option::parse(
        r#"{"inbounds":[{"type":"snell","tag":"in","listen":"127.0.0.1","listen_port":0,
             "version":6,"psk":"snell-psk-123456","mode":"bogus"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#
    )
    .is_err());
}

/// OUT-11 psk multi-user (option/snell.go
/// multi_user_authentication=psk, per-user PSK): v5, v6
/// shaped (default) and v6 unshaped inbounds identify the
/// user by trial-decrypting the first record header; each
/// user's own PSK echoes, an unknown PSK fails, and the
/// request userkey is not consulted in psk mode.
#[tokio::test]
async fn snell_psk_multi_user_chains() {
    let echo = echo_server().await;
    for (version, mode_field) in [(5, ""), (6, ""), (6, r#","mode":"unshaped""#)] {
        let (_server, addrs) = start(&format!(
            r#"{{"inbounds":[{{"type":"snell","tag":"snell-in","listen":"127.0.0.1",
                  "listen_port":0,"version":{version}{mode_field},
                  "multi_user_authentication":"psk",
                  "users":[{{"name":"alice","psk":"alice-psk-123456"}},
                            {{"name":"bob","psk":"bob-psk-12345678"}},
                            {{"psk":"unnamed-psk-1234"}}]}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        ))
        .await;
        let port = addrs["snell-in"].port();
        for psk in ["alice-psk-123456", "bob-psk-12345678", "unnamed-psk-1234"] {
            let (_client_engine, proxy) = client(format!(
                r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{port},
                    "version":{version}{mode_field},"psk":"{psk}",
                    "userkey":"surge-client"}}"#
            ))
            .await;
            let payload = format!("snell-psk-multi-v{version}{mode_field}-{psk}");
            assert_eq!(
                socks5_echo(proxy, echo, payload.as_bytes()).await,
                payload.as_bytes(),
                "v{version}{mode_field} user {psk}"
            );
        }
        let (_client_engine, proxy) = client(format!(
            r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "version":{version}{mode_field},"psk":"wrong-psk-123456",
                "userkey":"surge-client"}}"#
        ))
        .await;
        socks5_must_fail(proxy, echo).await;
    }
}

/// Shaped UDP-over-TCP packet records (real UDP egress).
#[tokio::test]
#[ignore]
async fn snell_v6_shaped_udp_chain() {
    require_udp();
    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await else {
                return;
            };
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });
    let psk = "snell-psk-123456";
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"snell","tag":"snell-in","listen":"127.0.0.1",
              "listen_port":0,"version":6,"psk":"{psk}"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    ))
    .await;
    let port = addrs["snell-in"].port();
    let (client_engine, _proxy) = client(format!(
        r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "version":6,"psk":"{psk}","reuse":true}}"#
    ))
    .await;
    let dst = singbox::udp::UdpAddr::new("127.0.0.1".to_string(), udp_echo_addr.port());
    let target = singbox::Target {
        host: dst.host.clone(),
        port: dst.port,
        network: "udp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let conn = client_engine.listen_packet(&target).await.unwrap();
    conn.send_to(b"snell-shaped-udp", &dst).await.unwrap();
    let (src, data) = tokio::time::timeout(std::time::Duration::from_secs(30), conn.recv_from())
        .await
        .expect("snell shaped udp timeout")
        .unwrap();
    assert_eq!(src.port, udp_echo_addr.port());
    assert_eq!(data, b"snell-shaped-udp");
}

/// hy2 bbr_profile conservative (inbound) / aggressive
/// (outbound) drive the profile BBR sender end to end;
/// unknown profile is an explicit parse error.
#[tokio::test]
#[ignore]
async fn hysteria2_bbr_profile_chains() {
    require_udp();
    let echo = echo_server().await;
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"hysteria2","tag":"hy2-in","listen":"127.0.0.1","listen_port":0,
              "bbr_profile":"conservative","brutal_debug":true,
              "users":[{{"name":"alice","password":"secret"}}],"tls":{}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        tls_inbound_json()
    ))
    .await;
    let port = addrs["hy2-in"].port();
    for profile in ["conservative", "standard", "aggressive"] {
        let (_client, proxy) = client(format!(
            r#"{{"type":"hysteria2","tag":"proxy","server":"127.0.0.1","server_port":{port},
                "password":"secret","bbr_profile":"{profile}",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
        ))
        .await;
        let payload: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            socks5_echo(proxy, echo, &payload).await,
            payload,
            "{profile}"
        );
    }
    assert!(option::parse(
        r#"{"outbounds":[{"type":"hysteria2","tag":"h","server":"127.0.0.1","server_port":443,
             "password":"x","bbr_profile":"bogus",
             "tls":{"enabled":true,"insecure":true}}]}"#
    )
    .is_err());
}

#[tokio::test]
async fn shadowsocks_detour_via_http_connect_front() {
    // Regression: protocol node with detour to an http CONNECT
    // front proxy (LAN pre-proxy shape). No such chain was
    // covered before; Vision/AnyTLS share the same connect path.
    let echo = echo_server().await;
    let (_server, addrs) = start(
        r#"{"inbounds":[
              {"type":"mixed","tag":"front","listen":"127.0.0.1","listen_port":0},
              {"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","listen_port":0,
                "network":["tcp"],"method":"aes-128-gcm","password":"ss-secret"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .await;
    let front_port = addrs["front"].port();
    let ss_port = addrs["ss-in"].port();
    let json = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[
              {{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{ss_port},
                "method":"aes-128-gcm","password":"ss-secret","detour":"front"}},
              {{"type":"http","tag":"front","server":"127.0.0.1","server_port":{front_port}}},
              {{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let (_client, addrs) = start(&json).await;
    assert_eq!(
        socks5_echo(addrs["in"], echo, b"hello detour ss").await,
        b"hello detour ss"
    );
}

/// D-01: the mixed inbound dispatches SOCKS4/4a (first byte
/// 0x04) as well as SOCKS5/HTTP, like official
/// protocol/mixed/inbound.go; previously 0x04 fell into the
/// HTTP parser and the connection died.
#[tokio::test]
async fn mixed_inbound_dispatches_socks4_and_4a() {
    let echo = echo_server().await;
    let (_engine, addrs) = start(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .await;
    let proxy = addrs["in"];
    // SOCKS4 CONNECT to 127.0.0.1:echo, empty userid.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&echo.port().to_be_bytes());
    req.extend_from_slice(&[127, 0, 0, 1, 0x00]);
    stream.write_all(&req).await.unwrap();
    let mut reply = [0u8; 8];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_exact(&mut reply),
    )
    .await
    .expect("socks4 reply through mixed inbound")
    .unwrap();
    assert_eq!(reply[1], 0x5a, "socks4 granted: {reply:?}");
    stream.write_all(b"socks4-mixed").await.unwrap();
    let mut got = [0u8; 12];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"socks4-mixed");
    drop(stream);
    // SOCKS4a: 0.0.0.1 marker + domain after the userid.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&echo.port().to_be_bytes());
    req.extend_from_slice(&[0, 0, 0, 1, 0x00]);
    req.extend_from_slice(b"localhost\x00");
    stream.write_all(&req).await.unwrap();
    let mut reply = [0u8; 8];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_exact(&mut reply),
    )
    .await
    .expect("socks4a reply through mixed inbound")
    .unwrap();
    assert_eq!(reply[1], 0x5a, "socks4a granted: {reply:?}");
    stream.write_all(b"socks4a-mixed").await.unwrap();
    let mut got = [0u8; 13];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"socks4a-mixed");
}

/// F-Q1: a TUIC client that never sends the authenticate uni
/// stream must not get its connect bi stream relayed (official
/// sing-quic tuic service closes after auth_timeout).
#[tokio::test]
#[ignore]
async fn tuic_unauthenticated_bi_stream_not_relayed() {
    require_udp();
    let echo = echo_server().await;
    let (_server, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"tuic","tag":"tuic-in","listen":"127.0.0.1","listen_port":0,
              "users":[{{"name":"alice","uuid":"{UUID}","password":"secret"}}],
              "auth_timeout":"1s","tls":{}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
        tls_inbound_json()
    ))
    .await;
    let port = addrs["tuic-in"].port();
    #[derive(Debug)]
    struct NoVerify;
    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _e: &rustls::pki_types::CertificateDer<'_>,
            _i: &[rustls::pki_types::CertificateDer<'_>],
            _s: &rustls::pki_types::ServerName<'_>,
            _o: &[u8],
            _n: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &rustls::pki_types::CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &rustls::pki_types::CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let mut tls_config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NoVerify))
    .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_config)).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let conn = endpoint
        .connect(
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();
    // No authenticate stream: straight to connect.
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut req = vec![5u8, 1, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    req.extend_from_slice(b"must-not-echo");
    send.write_all(&req).await.unwrap();
    let mut got = [0u8; 13];
    let read =
        tokio::time::timeout(std::time::Duration::from_secs(8), recv.read_exact(&mut got)).await;
    match read {
        Ok(Ok(_)) => panic!("unauthenticated tuic stream was relayed: {got:?}"),
        Ok(Err(_)) => {} // stream/connection closed: expected
        Err(_) => panic!("unauthenticated tuic stream neither relayed nor closed in 8s"),
    }
}

/// The selected identity must reach route rules even when the client
/// presents an unrelated userkey, and across repeated shaped connections.
#[tokio::test]
async fn snell_psk_scopes_routes_by_authenticated_user() {
    let echo = echo_server().await;
    let first = "a".repeat(16);
    let second = "b".repeat(16);
    let (_engine, addrs) = start(&format!(
        r#"{{"inbounds":[{{"type":"snell","tag":"snell-in","listen":"127.0.0.1",
            "listen_port":0,"version":6,"multi_user_authentication":"psk",
            "users":[{{"name":"allow","psk":"{first}"}},{{"name":"deny","psk":"{second}"}}]}}],
            "outbounds":[{{"type":"direct","tag":"d"}}],
            "route":{{"rules":[{{"auth_user":["allow"],"action":"route","outbound":"d"}},
                {{"action":"reject"}}]}}}}"#
    ))
    .await;
    let port = addrs["snell-in"].port();
    for (key, allow) in [(&second, false), (&first, true)] {
        let (_client, proxy) = client(format!(
            r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{port},
            "version":6,"psk":"{key}","userkey":"allow","reuse":true}}"#
        ))
        .await;
        if allow {
            for payload in [b"one", b"two"] {
                assert_eq!(socks5_echo(proxy, echo, payload).await, payload);
            }
        } else {
            socks5_must_fail(proxy, echo).await;
        }
    }
}

/// reF1nd defaults to per-user UserKey with one shared PSK. The
/// existing PSK-per-user tests exercise the other authentication model.
#[tokio::test]
async fn batch116_snell_userkey_matrix() {
    let echo = echo_server().await;
    for (version, mode) in [(5, ""), (6, ""), (6, r#","mode":"unshaped""#)] {
        let (_server,addrs)=start(&format!(r#"{{"inbounds":[{{"type":"snell","tag":"sn","listen":"127.0.0.1","listen_port":0,"version":{version}{mode},"psk":"synthetic-shared","users":[{{"name":"a","userkey":"synthetic-a"}},{{"name":"b","userkey":"synthetic-b"}}]}}],"outbounds":[{{"type":"direct","tag":"d"}}]}}"#)).await;
        let port = addrs["sn"].port();
        for user in ["a", "b", "unknown"] {
            let (_client,proxy)=client(format!(r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{port},"version":{version}{mode},"psk":"synthetic-shared","userkey":"synthetic-{user}"}}"#)).await;
            if user == "unknown" {
                socks5_must_fail(proxy, echo).await;
            } else {
                assert_eq!(
                    socks5_echo(proxy, echo, b"userkey matrix").await,
                    b"userkey matrix"
                );
            }
        }
    }
}

// Use the real inbound, outbound, and direct UDP socket. A successful
// send alone cannot tell us whether a peer received just a prefix.
mod udp_interop {
    use super::*;
    use serde_json::{json, Value};
    use singbox::udp::UdpAddr;
    use tokio::net::UdpSocket;
    use tokio::time::{timeout, Duration};

    fn fresh_id() -> String {
        let n = getrandom::u64().unwrap();
        format!(
            "{:08x}-{:04x}-4000-8000-{:012x}",
            n >> 32,
            n & 65535,
            getrandom::u64().unwrap() >> 16
        )
    }

    async fn exchange(mut inbound: Value, mut outbound: Value, sizes: &[usize]) {
        require_udp();
        let proto = inbound["type"].clone();
        let version = inbound["version"].clone();
        inbound["tag"] = json!("server");
        inbound["listen"] = json!("127.0.0.1");
        inbound["listen_port"] = json!(0);
        let (_server, addrs) = start(
            &json!({
                "inbounds": [inbound], "outbounds": [{"type":"direct","tag":"direct"}]
            })
            .to_string(),
        )
        .await;
        outbound["tag"] = json!("proxy");
        outbound["server"] = json!("127.0.0.1");
        outbound["server_port"] = json!(addrs["server"].port());
        let (engine, _) = client(outbound.to_string()).await;
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = UdpAddr::new("127.0.0.1", echo.local_addr().unwrap().port());
        let target = singbox::Target {
            host: dst.host.clone(),
            port: dst.port,
            network: "udp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let conn = timeout(Duration::from_secs(10), engine.listen_packet(&target))
            .await
            .expect("open UDP association")
            .unwrap();
        let mut buf = vec![0u8; 65536];
        for (index, &size) in sizes.iter().enumerate() {
            let payload: Vec<u8> = (0..size).map(|i| (i + index) as u8).collect();
            let send_and_echo = async {
                conn.send_to(&payload, &dst).await.unwrap();
                let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
                assert_eq!(n, size, "request length");
                assert!(buf[..n] == payload, "request content");
                echo.send_to(&buf[..n], peer).await.unwrap();
            };
            let (src, reply) = timeout(Duration::from_secs(5), async {
                // After the first round trip, poll the next read *before*
                // sending. A pending read must not block the writer.
                if index == 0 {
                    send_and_echo.await;
                    conn.recv_from().await
                } else {
                    tokio::join!(biased; conn.recv_from(), send_and_echo).0
                }
            })
            .await
            .unwrap_or_else(|_| panic!("UDP timeout {proto} {version} packet {index} size {size}"))
            .unwrap();
            assert_eq!(src, dst);
            assert_eq!(reply.len(), size, "reply length");
            assert!(reply == payload, "reply content");
        }
    }

    #[tokio::test]
    #[ignore]
    async fn snell_pending_read_allows_next_send() {
        for (version, lazy) in [(5, false), (6, false), (6, true)] {
            let side = json!({"type":"snell","version":version,"psk":fresh_id()});
            let mut outbound = side.clone();
            if lazy {
                outbound["quic_proxy_mode"] = json!(true);
            }
            exchange(side, outbound, &[32, 32, 32]).await;
        }
    }

    #[tokio::test]
    #[ignore]
    async fn snell_v5_first_large_packet_is_atomic() {
        let side = json!({"type":"snell","version":5,"psk":fresh_id()});
        exchange(side.clone(), side, &[4096]).await;
    }

    #[tokio::test]
    #[ignore]
    async fn tuic_uni_large_packet() {
        let (tls, cert) = tls_pair_json();
        let user = json!({"uuid":fresh_id(),"password":fresh_id()});
        let mut outbound = user.clone();
        outbound["type"] = json!("tuic");
        outbound["udp_relay_mode"] = json!("quic");
        outbound["tls"] = json!({"enabled":true,"server_name":"localhost",
            "alpn":["h3"],"certificate":serde_json::from_str::<Value>(&cert).unwrap()});
        let mut inbound = json!({"type":"tuic","users":[user],
            "tls":serde_json::from_str::<Value>(&tls).unwrap()});
        inbound["tls"]["alpn"] = json!(["h3"]);
        exchange(inbound, outbound, &[32, 1180, 1181, 1400, 4096, 32]).await;
    }

    #[tokio::test]
    #[ignore]
    async fn uot_legacy_and_v2() {
        for version in [1, 2] {
            for inbound in [
                json!({"type":"socks"}),
                json!({"type":"shadowsocks","method":"aes-128-gcm","password":fresh_id()}),
            ] {
                let mut outbound = inbound.clone();
                outbound["udp_over_tcp"] = json!({"enabled":true,"version":version});
                exchange(inbound, outbound, &[32, 1400, 32]).await;
            }
        }
    }

    #[tokio::test]
    #[ignore]
    async fn vless_packetaddr_round_trip() {
        let id = fresh_id();
        exchange(
            json!({"type":"vless","users":[{"uuid":id}]}),
            json!({"type":"vless","uuid":id,"packet_encoding":"packetaddr"}),
            &[32, 1400, 32],
        )
        .await;
    }
}
