//! Protocol batch 1: shadowsocks / vless (+ws) / trojan (+tls) through
//! sing-box JSON config -> mixed inbound -> outbound -> echo.
//! Servers are minimal self-implementations of the official wire formats
//! (shadowaead, sing-vmess vless, transport/trojan).

use aes_gcm::aead::{Aead, KeyInit};
use singbox::Engine;
use std::sync::Arc;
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

async fn socks5_echo(mixed_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "socks connect failed");
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(std::time::Duration::from_secs(30), s.read_exact(&mut out))
        .await
        .expect("echo timeout")
        .unwrap();
    out
}

async fn run_config(outbound_json: String) -> u16 {
    let config = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{outbound_json},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let options = option::parse(&config).unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    addrs["in"].port()
}

// ---- shadowsocks server (aes-256-gcm, shadowaead) ----

fn evp_key(password: &str, len: usize) -> Vec<u8> {
    use md5::Digest;
    let mut out = Vec::new();
    let mut prev = Vec::new();
    while out.len() < len {
        let mut h = md5::Md5::new();
        h.update(&prev);
        h.update(password.as_bytes());
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

fn subkey(master: &[u8], salt: &[u8]) -> aes_gcm::Aes256Gcm {
    let hk = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), master);
    let mut out = [0u8; 32];
    hk.expand(b"ss-subkey", &mut out).unwrap();
    aes_gcm::Aes256Gcm::new((&out).into())
}

fn nonce(c: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&c.to_le_bytes());
    n
}

async fn ss_server(password: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let master = evp_key(password, 32);
                let mut salt = [0u8; 32];
                if s.read_exact(&mut salt).await.is_err() {
                    return;
                }
                let dec = subkey(&master, &salt);
                let server_salt = [7u8; 32];
                let enc = subkey(&master, &server_salt);
                if s.write_all(&server_salt).await.is_err() {
                    return;
                }
                let (mut rd, mut wr) = tokio::io::split(s);
                // decrypt -> target
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
                tokio::spawn(async move {
                    let mut counter = 0u64;
                    let mut first = true;
                    loop {
                        let mut len_ct = [0u8; 18];
                        if rd.read_exact(&mut len_ct).await.is_err() {
                            break;
                        }
                        let Ok(len_pt) = dec.decrypt((&nonce(counter)).into(), &len_ct[..]) else {
                            break;
                        };
                        counter += 1;
                        let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                        let mut body_ct = vec![0u8; len + 16];
                        if rd.read_exact(&mut body_ct).await.is_err() {
                            break;
                        }
                        let Ok(mut body) = dec.decrypt((&nonce(counter)).into(), &body_ct[..])
                        else {
                            break;
                        };
                        counter += 1;
                        if first {
                            first = false;
                            // strip socksaddr header (ipv4 in test)
                            assert_eq!(body[0], 1);
                            body.drain(..7);
                        }
                        if tx.send(body).await.is_err() {
                            break;
                        }
                    }
                });
                // target echo handled inline: bounce decrypted back encrypted
                let mut counter = 0u64;
                while let Some(data) = rx.recv().await {
                    if data.is_empty() {
                        continue;
                    }
                    let len_ct = enc
                        .encrypt(
                            (&nonce(counter)).into(),
                            &(data.len() as u16).to_be_bytes()[..],
                        )
                        .unwrap();
                    counter += 1;
                    let body_ct = enc.encrypt((&nonce(counter)).into(), &data[..]).unwrap();
                    counter += 1;
                    if wr.write_all(&len_ct).await.is_err() || wr.write_all(&body_ct).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn shadowsocks_aes256_echo() {
    let echo = echo_server().await;
    let server = ss_server("test-password").await;
    let mixed = run_config(format!(
        r#"{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{server},"method":"aes-256-gcm","password":"test-password"}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"hello ss").await, b"hello ss");
}

// ---- vless server (plain + ws) ----

async fn vless_handle(mut s: TcpStream, ws: bool) {
    if ws {
        // read upgrade request, reply 101
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = s.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf).into_owned();
        s.write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                ws_accept(&head)
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        // echo ws frames payload back unmasked
        loop {
            let mut head = [0u8; 2];
            if s.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut len = (head[1] & 0x7F) as usize;
            if len == 126 {
                let mut b = [0u8; 2];
                s.read_exact(&mut b).await.unwrap();
                len = u16::from_be_bytes(b) as usize;
            }
            let mut mask = [0u8; 4];
            if head[1] & 0x80 != 0 {
                s.read_exact(&mut mask).await.unwrap();
            }
            let mut payload = vec![0u8; len];
            s.read_exact(&mut payload).await.unwrap();
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
            // first frame carries vless header; strip it once
            static STRIP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
            if STRIP.swap(false, std::sync::atomic::Ordering::SeqCst) {
                // version+uuid+addonslen+cmd+port+addrtype+ipv4
                payload.drain(..1 + 16 + 1 + 1 + 2 + 1 + 4);
                // vless response header [version][addons len]
                payload.splice(0..0, [0u8, 0]);
            }
            if payload.is_empty() {
                continue;
            }
            let mut frame = vec![0x82u8, payload.len() as u8];
            frame.extend_from_slice(&payload);
            if s.write_all(&frame).await.is_err() {
                return;
            }
        }
    } else {
        let mut head = [0u8; 1 + 16 + 1];
        if s.read_exact(&mut head).await.is_err() {
            return;
        }
        assert_eq!(head[0], 0);
        let addons_len = head[17] as usize;
        let mut rest = vec![0u8; addons_len + 1 + 2 + 1 + 4];
        s.read_exact(&mut rest).await.unwrap();
        // vless response header [version][addons len]
        s.write_all(&[0u8, 0]).await.unwrap();
        // echo raw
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
    }
}

async fn vless_server(ws: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            tokio::spawn(vless_handle(s, ws));
        }
    });
    port
}

#[tokio::test]
async fn vless_plain_and_ws_echo() {
    let echo = echo_server().await;
    let server = vless_server(false).await;
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"123e4567-e89b-12d3-a456-426614174000"}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello vless").await,
        b"hello vless"
    );

    let server = vless_server(true).await;
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"123e4567-e89b-12d3-a456-426614174000","transport":{{"type":"ws","path":"/ws"}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"hello ws").await, b"hello ws");
}

// ---- trojan server (tls, self-signed) ----

#[allow(deprecated)]
async fn trojan_server() -> u16 {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                // hex(sha224) 56 + CRLF + cmd + socksaddr(ipv4) + CRLF
                let mut head = vec![0u8; 56 + 2 + 1 + 7 + 2];
                if tls.read_exact(&mut head).await.is_err() {
                    return;
                }
                assert_eq!(&head[56..58], b"\r\n");
                assert_eq!(head[58], 1);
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
            });
        }
    });
    port
}

#[tokio::test]
async fn trojan_tls_echo() {
    let echo = echo_server().await;
    let server = trojan_server().await;
    let mixed = run_config(format!(
        r#"{{"type":"trojan","tag":"proxy","server":"127.0.0.1","server_port":{server},"password":"secret","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello trojan").await,
        b"hello trojan"
    );
}

#[test]
fn unimplemented_fields_listed() {
    // utls/reality/grpc/multiplex, dialer bind_interface,
    // shadowsocks plugin, inbound quic/xhttp transports and
    // hysteria2 realm are implemented; realm without STUN
    // servers is a validation error (realm.NewServer).
    let err = option::parse(
        r#"{"inbounds":[
          {"type":"hysteria2","tag":"b","listen_port":443,
           "users":[{"name":"u","password":"pw"}],
           "tls":{"enabled":true,"server_name":"example.com"},
           "realm":{"server_url":"https://realm.example.com","token":"t","realm_id":"r1"}}
        ]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("at least one STUN server is required"),
        "{err}"
    );
    // Valid realm parses on both sides.
    option::parse(
        r#"{"inbounds":[
          {"type":"hysteria2","tag":"b","listen_port":443,
           "users":[{"name":"u","password":"pw"}],
           "tls":{"enabled":true,"server_name":"example.com"},
           "realm":{"server_url":"https://realm.example.com","token":"t",
                    "realm_id":"r1","stun_servers":["stun.example.com"]}}
        ],
        "outbounds":[
          {"type":"hysteria2","tag":"a","password":"pw",
           "tls":{"enabled":true,"server_name":"example.com"},
           "realm":{"server_url":"https://realm.example.com","token":"t",
                    "realm_id":"r1","stun_servers":["stun.example.com"]}}
        ]}"#,
    )
    .unwrap();
    // Implemented surface parses: reality+utls+grpc+multiplex.
    option::parse(
        r#"{"outbounds":[
          {"type":"vless","tag":"a","server":"x","server_port":443,"uuid":"u",
           "tls":{"enabled":true,"server_name":"example.com",
                  "utls":{"enabled":true,"fingerprint":"chrome"},
                  "reality":{"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"0123abcd"}},
           "transport":{"type":"grpc","service_name":"s"},
           "multiplex":{"enabled":true,"protocol":"smux"}}
        ]}"#,
    )
    .unwrap();
}
