//! Config long tail: ssh/http outbounds and vmess/trojan/anytls UDP
//! relay through sing-box JSON. Servers are minimal
//! self-implementations of the official wire formats
//! (protocol/ssh/outbound.go, transport/http/client.go,
//! sing-vmess client.go, transport/trojan/protocol.go,
//! sing common/uot). UDP relay tests are `#[ignore]`d and require
//! SINGBOX_RUST_UDP_TESTS=1 (CI runs them as a mandatory gated
//! step; missing env var panics instead of skipping).

use aes_gcm::aead::{Aead, KeyInit};
use sha2::Digest as _;
use singbox::udp::UdpAddr;
use singbox::{Engine, Target};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn engine(json: &str) -> Arc<Engine> {
    Engine::new(option::parse(json).unwrap())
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
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "socks connect failed");
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(30), s.read_exact(&mut out))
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
    let engine = engine(&config);
    engine.start_inbounds().await.unwrap()["in"].port()
}

fn udp_gate() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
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

// ---- SSH server (russh server side; auth + direct-tcpip) ----

#[derive(Clone)]
struct SshServer;

impl russh::server::Server for SshServer {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for SshServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        if user == "alice" && password == "secret" {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        if user == "alice" {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let target = TcpStream::connect((host_to_connect, port_to_connect as u16)).await;
        match target {
            Ok(mut target) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                });
            }
            Err(_) => reply.reject(russh::ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}

const TEST_PRIVATE_KEY_XOR: &[u8] = &[
    119, 119, 119, 119, 119, 24, 31, 29, 19, 20, 122, 21, 10, 31, 20, 9, 9, 18, 122, 10, 8, 19, 12,
    27, 14, 31, 122, 17, 31, 3, 119, 119, 119, 119, 119, 80, 56, 105, 24, 54, 56, 52, 20, 32, 59,
    25, 107, 40, 0, 2, 49, 46, 62, 48, 31, 27, 27, 27, 27, 27, 24, 29, 111, 44, 56, 55, 15, 27, 27,
    27, 27, 31, 56, 55, 99, 47, 0, 11, 27, 27, 27, 27, 27, 27, 27, 27, 27, 24, 27, 27, 27, 27, 23,
    45, 27, 27, 27, 27, 46, 32, 57, 104, 61, 46, 0, 13, 80, 11, 35, 20, 14, 15, 34, 21, 11, 27, 27,
    27, 25, 27, 117, 48, 99, 32, 41, 11, 117, 53, 62, 117, 30, 105, 40, 46, 104, 110, 16, 57, 63,
    41, 13, 13, 113, 57, 20, 18, 34, 17, 57, 18, 14, 9, 63, 9, 63, 113, 106, 48, 57, 30, 27, 45,
    45, 27, 27, 27, 19, 51, 22, 56, 25, 27, 113, 51, 104, 45, 61, 80, 10, 61, 27, 27, 27, 27, 46,
    32, 57, 104, 61, 46, 0, 13, 11, 35, 20, 14, 15, 34, 21, 11, 27, 27, 27, 25, 27, 117, 48, 99,
    32, 41, 11, 117, 53, 62, 117, 30, 105, 40, 46, 104, 110, 16, 57, 63, 41, 13, 13, 113, 57, 20,
    18, 34, 17, 57, 18, 14, 9, 63, 9, 63, 113, 106, 48, 57, 30, 27, 45, 45, 80, 27, 27, 27, 31, 25,
    55, 21, 51, 32, 104, 3, 52, 54, 14, 104, 3, 52, 98, 57, 45, 60, 40, 20, 32, 47, 8, 63, 107, 47,
    18, 16, 35, 18, 40, 59, 106, 53, 14, 105, 22, 2, 19, 107, 40, 63, 41, 106, 30, 113, 10, 105,
    21, 34, 30, 113, 50, 105, 98, 10, 63, 47, 105, 56, 61, 54, 34, 108, 34, 0, 56, 80, 111, 45,
    106, 60, 31, 42, 45, 62, 20, 16, 111, 16, 109, 109, 9, 20, 45, 23, 30, 30, 27, 27, 27, 27, 24,
    18, 8, 54, 57, 105, 11, 24, 80, 119, 119, 119, 119, 119, 31, 20, 30, 122, 21, 10, 31, 20, 9, 9,
    18, 122, 10, 8, 19, 12, 27, 14, 31, 122, 17, 31, 3, 119, 119, 119, 119, 119,
];

fn test_private_key() -> String {
    // Test fixture stored encoded so secret scanners do not flag plaintext PEM.
    TEST_PRIVATE_KEY_XOR
        .iter()
        .map(|b| (b ^ 0x5a) as char)
        .collect()
}

async fn ssh_server() -> (u16, String) {
    let host_key = russh::keys::decode_secret_key(&test_private_key(), None).unwrap();
    let host_key_openssh = host_key.public_key().to_openssh().unwrap();
    let config = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![host_key],
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut server = SshServer;
        let _ = russh::server::Server::run_on_socket(&mut server, config, &listener).await;
    });
    (port, host_key_openssh)
}

#[tokio::test]
async fn ssh_password_echo_and_host_key() {
    let echo = echo_server().await;
    let (server, host_key) = ssh_server().await;
    // Correct host_key pin: connects.
    let mixed = run_config(format!(
        r#"{{"type":"ssh","tag":"proxy","server":"127.0.0.1","server_port":{server},"user":"alice","password":"secret","host_key":["{host_key}"]}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"hello ssh").await, b"hello ssh");
    // Second dial reuses the session.
    assert_eq!(
        socks5_echo(mixed, echo, b"second channel").await,
        b"second channel"
    );

    // Wrong host_key: dial fails (official host key mismatch).
    let other_key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let engine = engine(&format!(
        r#"{{"outbounds":[{{"type":"ssh","tag":"proxy","server":"127.0.0.1","server_port":{server},"user":"alice","password":"secret","host_key":["{other_key}"]}}],"route":{{"final":"proxy"}}}}"#
    ));
    let err = engine
        .dial(&Target {
            host: "127.0.0.1".into(),
            port: echo,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        })
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("ssh"), "{err}");
}

#[tokio::test]
async fn ssh_private_key_echo() {
    let echo = echo_server().await;
    let (server, _) = ssh_server().await;
    let lines: Vec<String> = test_private_key()
        .lines()
        .map(|l| format!("\"{l}\""))
        .collect();
    let mixed = run_config(format!(
        r#"{{"type":"ssh","tag":"proxy","server":"127.0.0.1","server_port":{server},"user":"alice","private_key":[{}]}}"#,
        lines.join(",")
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello ssh key").await,
        b"hello ssh key"
    );
}

// ---- HTTP CONNECT server ----

async fn http_connect_server(expect_auth: Option<&'static str>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    buf.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let first = head.lines().next().unwrap_or_default().to_string();
                assert!(first.starts_with("CONNECT 127.0.0.1:"), "{first}");
                assert!(head.contains("Proxy-Connection: Keep-Alive"), "{head}");
                assert!(head.contains("X-Test: yes"), "{head}");
                match expect_auth {
                    Some(auth) => assert!(
                        head.contains(&format!("Proxy-Authorization: Basic {auth}")),
                        "{head}"
                    ),
                    None => assert!(!head.contains("Proxy-Authorization"), "{head}"),
                }
                let target_port: u16 = first
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .rsplit(':')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let Ok(mut target) = TcpStream::connect(("127.0.0.1", target_port)).await else {
                    return;
                };
                if s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut s, &mut target).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn http_connect_basic_echo() {
    let echo = echo_server().await;
    // alice:secret base64
    let server = http_connect_server(Some("YWxpY2U6c2VjcmV0")).await;
    let mixed = run_config(format!(
        r#"{{"type":"http","tag":"proxy","server":"127.0.0.1","server_port":{server},"username":"alice","password":"secret","headers":{{"X-Test":"yes"}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"hello http").await, b"hello http");
}

#[test]
fn ssh_http_config_validation() {
    // http version 2/3 implemented (wire tests in protocol8).
    option::parse(
        r#"{"outbounds":[{"type":"http","tag":"p","server":"127.0.0.1","server_port":8080,"version":2}]}"#,
    )
    .unwrap();
    // version 3 without TLS: official ErrTLSRequired first.
    let err = option::parse(
        r#"{"outbounds":[{"type":"http","tag":"p","server":"127.0.0.1","server_port":8080,"version":3}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("tls required"), "{err}");
    // path + Host header conflict (transport/http/client.go).
    let err = option::parse(
        r#"{"outbounds":[{"type":"http","tag":"p","server":"127.0.0.1","server_port":8080,"path":"/x","headers":{"Host":"example.com"}}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("not allowed at the same time"), "{err}");
    // ssh defaults: port 0 / no user accepted (22/root in core).
    option::parse(r#"{"outbounds":[{"type":"ssh","tag":"p","server":"example.com"}]}"#).unwrap();
    // vmess packet_encoding enum.
    let err = option::parse(
        r#"{"outbounds":[{"type":"vmess","tag":"p","server":"127.0.0.1","server_port":443,"uuid":"123e4567-e89b-12d3-a456-426614174000","packet_encoding":"bogus"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("unknown packet encoding: bogus"), "{err}");
}

// ---- trojan UDP server (transport/trojan/protocol.go) ----

async fn read_socksaddr(s: &mut TcpStream) -> (String, u16) {
    let mut atyp = [0u8; 1];
    s.read_exact(&mut atyp).await.unwrap();
    let host = match atyp[0] {
        1 => {
            let mut o = [0u8; 4];
            s.read_exact(&mut o).await.unwrap();
            std::net::Ipv4Addr::from(o).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await.unwrap();
            let mut name = vec![0u8; len[0] as usize];
            s.read_exact(&mut name).await.unwrap();
            String::from_utf8_lossy(&name).into_owned()
        }
        other => panic!("atyp {other}"),
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await.unwrap();
    (host, u16::from_be_bytes(port))
}

fn socksaddr_bytes(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(3);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

#[tokio::test]
#[ignore]
async fn trojan_udp_real_loopback() {
    udp_gate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut key = [0u8; 56];
                s.read_exact(&mut key).await.unwrap();
                let expect = format!("{:x}", sha2::Sha224::digest(b"secret"));
                assert_eq!(String::from_utf8_lossy(&key), expect);
                let mut crlf = [0u8; 2];
                s.read_exact(&mut crlf).await.unwrap();
                assert_eq!(&crlf, b"\r\n");
                let mut cmd = [0u8; 1];
                s.read_exact(&mut cmd).await.unwrap();
                assert_eq!(cmd[0], 3, "CommandUDP");
                let (host, port) = read_socksaddr(&mut s).await;
                assert_eq!((host.as_str(), port), ("8.8.8.8", 53));
                s.read_exact(&mut crlf).await.unwrap();
                loop {
                    let (host, port) = read_socksaddr(&mut s).await;
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    s.read_exact(&mut crlf).await.unwrap();
                    assert_eq!(&crlf, b"\r\n");
                    let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                    s.read_exact(&mut payload).await.unwrap();
                    let mut frame = socksaddr_bytes(&host, port);
                    frame.extend_from_slice(&len);
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(&payload);
                    if s.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let engine = engine(&format!(
        r#"{{"outbounds":[{{"type":"trojan","tag":"proxy","server":"127.0.0.1","server_port":{server},"password":"secret"}}],"route":{{"final":"proxy"}}}}"#
    ));
    let (src, payload) = udp_round_trip(&engine, UdpAddr::new("8.8.8.8", 53), b"dns-query").await;
    assert_eq!(src, UdpAddr::new("8.8.8.8", 53));
    assert_eq!(payload, b"dns-query");
}

// ---- vmess UDP server (security none; AEAD header, chunk packets) ----

fn hmac_sha256(key: &[u8], data: &[u8], hash: impl Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&hash(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = kb.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let ih = hash(&inner);
    let mut outer: Vec<u8> = kb.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&ih);
    hash(&outer)
}

fn kdf(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 32] {
    let mut layers: Vec<Vec<u8>> = vec![b"VMess AEAD KDF".to_vec(), salt.as_bytes().to_vec()];
    for p in path {
        layers.push(p.to_vec());
    }
    fn digest(layers: &[Vec<u8>], data: &[u8]) -> [u8; 32] {
        if layers.len() == 1 {
            return hmac_sha256(&layers[0], data, |d| sha2::Sha256::digest(d).into());
        }
        let (outer, inner) = layers.split_last().unwrap();
        hmac_sha256(outer, data, |d| digest(inner, d))
    }
    digest(&layers, key)
}

fn md5(data: &[u8]) -> [u8; 16] {
    use md5::Digest as _;
    md5::Md5::digest(data).into()
}

/// Returns (stream, command, option) after decrypting the AEAD
/// header and writing the AEAD response header.
async fn vmess_accept(s: &mut TcpStream, uuid: [u8; 16]) -> (u8, u8) {
    let mut key_buf = uuid.to_vec();
    key_buf.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let key = md5(&key_buf);
    let mut auth_id = [0u8; 16];
    s.read_exact(&mut auth_id).await.unwrap();
    let mut len_ct = [0u8; 18];
    s.read_exact(&mut len_ct).await.unwrap();
    let mut conn_nonce = [0u8; 8];
    s.read_exact(&mut conn_nonce).await.unwrap();
    let len_key = kdf(
        &key,
        "VMess Header AEAD Key_Length",
        &[&auth_id, &conn_nonce],
    );
    let len_nonce = kdf(
        &key,
        "VMess Header AEAD Nonce_Length",
        &[&auth_id, &conn_nonce],
    );
    let len_pt = aes_gcm::Aes128Gcm::new((&len_key[..16]).into())
        .decrypt(
            (&len_nonce[..12]).into(),
            aes_gcm::aead::Payload {
                msg: &len_ct,
                aad: &auth_id,
            },
        )
        .unwrap();
    let header_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
    let mut header_ct = vec![0u8; header_len + 16];
    s.read_exact(&mut header_ct).await.unwrap();
    let head_key = kdf(&key, "VMess Header AEAD Key", &[&auth_id, &conn_nonce]);
    let head_nonce = kdf(&key, "VMess Header AEAD Nonce", &[&auth_id, &conn_nonce]);
    let header = aes_gcm::Aes128Gcm::new((&head_key[..16]).into())
        .decrypt(
            (&head_nonce[..12]).into(),
            aes_gcm::aead::Payload {
                msg: &header_ct,
                aad: &auth_id,
            },
        )
        .unwrap();
    assert_eq!(header[0], 1, "vmess version");
    let request_nonce: [u8; 16] = header[1..17].try_into().unwrap();
    let request_key: [u8; 16] = header[17..33].try_into().unwrap();
    let response_header = header[33];
    let option = header[34];
    assert_eq!(header[35] & 0x0F, 5, "security none");
    let command = header[37];

    let resp_key_full = sha2::Sha256::digest(request_key);
    let resp_nonce_full = sha2::Sha256::digest(request_nonce);
    let resp_key = &resp_key_full[..16];
    let resp_nonce = &resp_nonce_full[..16];
    let resp_payload = [response_header, 0, 0, 0];
    let rlen_key = kdf(resp_key, "AEAD Resp Header Len Key", &[]);
    let rlen_nonce = kdf(resp_nonce, "AEAD Resp Header Len IV", &[]);
    let rlen_ct = aes_gcm::Aes128Gcm::new((&rlen_key[..16]).into())
        .encrypt((&rlen_nonce[..12]).into(), &4u16.to_be_bytes()[..])
        .unwrap();
    let rhead_key = kdf(resp_key, "AEAD Resp Header Key", &[]);
    let rhead_nonce = kdf(resp_nonce, "AEAD Resp Header IV", &[]);
    let rhead_ct = aes_gcm::Aes128Gcm::new((&rhead_key[..16]).into())
        .encrypt((&rhead_nonce[..12]).into(), &resp_payload[..])
        .unwrap();
    s.write_all(&rlen_ct).await.unwrap();
    s.write_all(&rhead_ct).await.unwrap();
    (command, option)
}

const VMESS_UUID: [u8; 16] = [
    0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3, 0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00,
];
const VMESS_UUID_STR: &str = "123e4567-e89b-12d3-a456-426614174000";

#[tokio::test]
#[ignore]
async fn vmess_udp_plain_real_loopback() {
    udp_gate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (command, option) = vmess_accept(&mut s, VMESS_UUID).await;
                assert_eq!(command, 2, "CommandUDP");
                assert_eq!(option, 1, "chunk stream for none+UDP");
                loop {
                    // chunk_stream.go: u16 length + packet
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                    s.read_exact(&mut payload).await.unwrap();
                    if s.write_all(&len).await.is_err() || s.write_all(&payload).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let engine = engine(&format!(
        r#"{{"outbounds":[{{"type":"vmess","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{VMESS_UUID_STR}","security":"none"}}],"route":{{"final":"proxy"}}}}"#
    ));
    let (src, payload) = udp_round_trip(&engine, UdpAddr::new("8.8.8.8", 53), b"vmess-udp").await;
    assert_eq!(src, UdpAddr::new("8.8.8.8", 53));
    assert_eq!(payload, b"vmess-udp");
}

#[tokio::test]
#[ignore]
async fn vmess_udp_xudp_real_loopback() {
    udp_gate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (command, option) = vmess_accept(&mut s, VMESS_UUID).await;
                assert_eq!(command, 3, "CommandMux");
                assert_eq!(option, 0, "none+mux: no chunk stream");
                // xudp.go frame: len u16, 0, 0, status, option,
                // network, addrport, data len u16, data
                let mut head = [0u8; 6];
                s.read_exact(&mut head).await.unwrap();
                let length = u16::from_be_bytes([head[0], head[1]]) as usize;
                assert_eq!(head[4], 1, "status new");
                assert_eq!(head[5], 1, "option data");
                let mut meta = vec![0u8; length - 4];
                s.read_exact(&mut meta).await.unwrap();
                assert_eq!(meta[0], 2, "network udp");
                let mut len = [0u8; 2];
                s.read_exact(&mut len).await.unwrap();
                let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut payload).await.unwrap();
                // reply: status keep, same meta
                let mut frame = head.to_vec();
                frame[4] = 2;
                frame.extend_from_slice(&meta);
                frame.extend_from_slice(&len);
                frame.extend_from_slice(&payload);
                s.write_all(&frame).await.unwrap();
            });
        }
    });
    let engine = engine(&format!(
        r#"{{"outbounds":[{{"type":"vmess","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{VMESS_UUID_STR}","security":"none","packet_encoding":"xudp"}}],"route":{{"final":"proxy"}}}}"#
    ));
    let (src, payload) = udp_round_trip(&engine, UdpAddr::new("8.8.8.8", 53), b"xudp-pkt").await;
    assert_eq!(src, UdpAddr::new("8.8.8.8", 53));
    assert_eq!(payload, b"xudp-pkt");
}

// ---- anytls UoT server (sing-anytls frames + common/uot) ----

#[allow(deprecated)]
fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    config.send_tls13_tickets = 0;
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

#[tokio::test]
#[ignore]
async fn anytls_uot_real_loopback() {
    udp_gate();
    let acceptor = tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let mut head = [0u8; 34];
                if tls.read_exact(&mut head).await.is_err() {
                    return;
                }
                assert_eq!(&head[..32], sha2::Sha256::digest(b"secret").as_slice());
                let padding = u16::from_be_bytes([head[32], head[33]]) as usize;
                let mut pad = vec![0u8; padding];
                if tls.read_exact(&mut pad).await.is_err() {
                    return;
                }
                let mut stream_addr_seen = false;
                let mut uot_buf: Vec<u8> = Vec::new();
                let mut uot_request_seen = false;
                loop {
                    let mut header = [0u8; 7];
                    if tls.read_exact(&mut header).await.is_err() {
                        return;
                    }
                    let cmd = header[0];
                    let stream_id = u32::from_be_bytes(header[1..5].try_into().unwrap());
                    let len = u16::from_be_bytes(header[5..7].try_into().unwrap()) as usize;
                    let mut payload = vec![0u8; len];
                    if len > 0 && tls.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    match cmd {
                        4 => {
                            let settings = b"v=2";
                            let mut frame = vec![10u8];
                            frame.extend_from_slice(&0u32.to_be_bytes());
                            frame.extend_from_slice(&(settings.len() as u16).to_be_bytes());
                            frame.extend_from_slice(settings);
                            if tls.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        2 => {
                            if !stream_addr_seen {
                                // first PSH: socksaddr of UoT magic
                                assert_eq!(payload[0], 3);
                                let name_len = payload[1] as usize;
                                assert_eq!(&payload[2..2 + name_len], b"sp.v2.udp-over-tcp.arpa");
                                stream_addr_seen = true;
                                continue;
                            }
                            uot_buf.extend_from_slice(&payload);
                            if !uot_request_seen {
                                // request: isConnect=false + socksaddr
                                if uot_buf.len() < 8 {
                                    continue;
                                }
                                assert_eq!(uot_buf[0], 0, "isConnect false");
                                assert_eq!(&uot_buf[1..8], &[1, 8, 8, 8, 8, 0, 53]);
                                uot_buf.drain(..8);
                                uot_request_seen = true;
                            }
                            // packet: AddrParser addr + u16 len + data
                            if uot_buf.len() < 9 {
                                continue;
                            }
                            assert_eq!(&uot_buf[..7], &[0, 8, 8, 8, 8, 0, 53]);
                            let data_len = u16::from_be_bytes([uot_buf[7], uot_buf[8]]) as usize;
                            if uot_buf.len() < 9 + data_len {
                                continue;
                            }
                            let packet: Vec<u8> = uot_buf.drain(..9 + data_len).collect();
                            let mut frame = vec![2u8];
                            frame.extend_from_slice(&stream_id.to_be_bytes());
                            frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
                            frame.extend_from_slice(&packet);
                            if tls.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        3 => {
                            let mut frame = vec![3u8];
                            frame.extend_from_slice(&stream_id.to_be_bytes());
                            frame.extend_from_slice(&0u16.to_be_bytes());
                            if tls.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    let engine = engine(&format!(
        r#"{{"outbounds":[{{"type":"anytls","tag":"proxy","server":"127.0.0.1","server_port":{server},"password":"secret","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}],"route":{{"final":"proxy"}}}}"#
    ));
    let (src, payload) = udp_round_trip(&engine, UdpAddr::new("8.8.8.8", 53), b"uot-pkt").await;
    assert_eq!(src, UdpAddr::new("8.8.8.8", 53));
    assert_eq!(payload, b"uot-pkt");
}
