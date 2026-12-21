//! Outbound long tail: naive / snell / hysteria v1 / cns / tor /
//! bridge / shadowsocksr + provider links.
//!
//! Servers are minimal self-implementations of the official wire
//! formats (protocol/naive inbound padding, sing-snell records,
//! sing-quic hysteria v1, SBR protocol/cns). QUIC/UDP tests are
//! `#[ignore]`d and require SINGBOX_RUST_UDP_TESTS=1 (CI gated
//! step; missing env var panics instead of skipping).

#![allow(deprecated)]

use aes_gcm::aead::{Aead, KeyInit};
use singbox::udp::UdpAddr;
use singbox::{Engine, Target};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn engine(json: &str) -> Arc<Engine> {
    Engine::new(option::parse(json).unwrap())
}

async fn run_config(outbound_json: String) -> (Arc<Engine>, u16) {
    let config = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{outbound_json},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let engine = engine(&config);
    let port = engine.start_inbounds().await.unwrap()["in"].port();
    (engine, port)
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

// ---- CNS mock (SBR protocol/cns + transport/cns) ----

fn xorcrypt(data: &mut [u8], password: &[u8], mut sub: usize) -> usize {
    if password.is_empty() {
        return 0;
    }
    sub %= password.len();
    for byte in data.iter_mut() {
        *byte ^= password[sub] | (sub as u8);
        sub += 1;
        if sub == password.len() {
            sub = 0;
        }
    }
    sub
}

async fn read_until(s: &mut TcpStream, needle: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        s.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
        if buf.ends_with(needle) {
            return buf;
        }
        assert!(buf.len() < 65536);
    }
}

async fn cns_server(password: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let header = read_until(&mut s, b"\r\n\r\n").await;
                let text = String::from_utf8_lossy(&header).into_owned();
                assert!(text.starts_with("CONNECT / HTTP/1.1\r\n"), "{text}");
                assert!(text.contains("Meng: "), "{text}");
                let udp = text.contains("\r\nhttpUDP\r\n");
                s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                if udp {
                    // Frames: u16le len + body, whole frame xored
                    // with continuous position per direction.
                    let mut read_pos = 0usize;
                    let mut write_pos = 0usize;
                    loop {
                        let mut len = [0u8; 2];
                        if s.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        xorcrypt(&mut len, password.as_bytes(), read_pos);
                        read_pos = (read_pos + 2) % password.len().max(1);
                        let body_len = u16::from_le_bytes(len) as usize;
                        let mut body = vec![0u8; body_len];
                        s.read_exact(&mut body).await.unwrap();
                        xorcrypt(&mut body, password.as_bytes(), read_pos);
                        read_pos = (read_pos + body_len) % password.len().max(1);
                        // Echo frame back unchanged (plaintext).
                        let mut frame = Vec::new();
                        frame.extend_from_slice(&(body_len as u16).to_le_bytes());
                        frame.extend_from_slice(&body);
                        write_pos = xorcrypt(&mut frame, password.as_bytes(), write_pos);
                        if s.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                } else {
                    let mut read_pos = 0usize;
                    let mut write_pos = 0usize;
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                let mut data = buf[..n].to_vec();
                                read_pos = xorcrypt(&mut data, password.as_bytes(), read_pos);
                                write_pos = xorcrypt(&mut data, password.as_bytes(), write_pos);
                                if s.write_all(&data).await.is_err() {
                                    return;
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
async fn cns_tcp_and_udp_echo() {
    let server = cns_server("secret").await;
    let (engine, mixed) = run_config(format!(
        r#"{{"type":"cns","tag":"proxy","server":"127.0.0.1","server_port":{server},"password":"secret"}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, 443, b"cns-tcp-payload").await,
        b"cns-tcp-payload"
    );
    let (dst, data) = udp_round_trip(
        &engine,
        UdpAddr::new("127.0.0.1".to_string(), 5353),
        b"cns-udp-payload",
    )
    .await;
    assert_eq!(dst.port, 5353);
    assert_eq!(data, b"cns-udp-payload");
}

// ---- Snell mock (sing-snell record layer) ----

fn derive_key(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let params = argon2::Params::new(8, 3, 1, Some(32)).unwrap();
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(psk, salt, &mut out)
        .unwrap();
    out.truncate(key_len);
    out
}

struct SnellServerConn {
    version: i64,
    mode: String,
    psk: Vec<u8>,
    read_cipher: Option<aes_gcm::Aes128Gcm>,
    read_chacha: Option<chacha20poly1305::ChaCha20Poly1305>,
    read_nonce: [u8; 12],
    write_cipher: Option<aes_gcm::Aes128Gcm>,
    write_chacha: Option<chacha20poly1305::ChaCha20Poly1305>,
    write_nonce: [u8; 12],
    write_salt_sent: bool,
    first_record: bool,
}

fn bump(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

impl SnellServerConn {
    fn new(version: i64, mode: &str, psk: &str) -> Self {
        Self {
            version,
            mode: mode.to_string(),
            psk: psk.as_bytes().to_vec(),
            read_cipher: None,
            read_chacha: None,
            read_nonce: [0; 12],
            write_cipher: None,
            write_chacha: None,
            write_nonce: [0; 12],
            write_salt_sent: false,
            first_record: true,
        }
    }

    fn legacy(&self) -> bool {
        self.version <= 3
    }

    fn raw(&self) -> bool {
        self.version == 6 && self.mode == "unsafe-raw"
    }

    async fn init_read(&mut self, s: &mut TcpStream) {
        if self.raw() || self.read_cipher.is_some() || self.read_chacha.is_some() {
            return;
        }
        let mut salt = [0u8; 16];
        s.read_exact(&mut salt).await.unwrap();
        if self.version == 1 {
            self.read_chacha = Some(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&derive_key(
                    &self.psk, &salt, 32,
                ))
                .unwrap(),
            );
        } else {
            self.read_cipher = Some(
                aes_gcm::Aes128Gcm::new_from_slice(&derive_key(&self.psk, &salt, 16)).unwrap(),
            );
        }
    }

    fn open(&mut self, cipher: &[u8]) -> Vec<u8> {
        let plain = if let Some(c) = &self.read_chacha {
            c.decrypt(
                chacha20poly1305::Nonce::from_slice(&self.read_nonce),
                cipher,
            )
            .unwrap()
        } else {
            self.read_cipher
                .as_ref()
                .unwrap()
                .decrypt(aes_gcm::Nonce::from_slice(&self.read_nonce), cipher)
                .unwrap()
        };
        bump(&mut self.read_nonce);
        plain
    }

    fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let cipher = if let Some(c) = &self.write_chacha {
            c.encrypt(
                chacha20poly1305::Nonce::from_slice(&self.write_nonce),
                plain,
            )
            .unwrap()
        } else {
            self.write_cipher
                .as_ref()
                .unwrap()
                .encrypt(aes_gcm::Nonce::from_slice(&self.write_nonce), plain)
                .unwrap()
        };
        bump(&mut self.write_nonce);
        cipher
    }

    async fn read_record(&mut self, s: &mut TcpStream) -> Option<Vec<u8>> {
        self.init_read(s).await;
        if self.legacy() {
            let mut len_cipher = [0u8; 18];
            s.read_exact(&mut len_cipher).await.ok()?;
            let len_plain = self.open(&len_cipher);
            let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            if len == 0 {
                // Zero chunk: EOF marker (tag only follows).
                let mut tag = [0u8; 16];
                let _ = s.read_exact(&mut tag).await;
                return None;
            }
            let mut cipher = vec![0u8; len + 16];
            s.read_exact(&mut cipher).await.ok()?;
            return Some(self.open(&cipher));
        }
        if self.raw() {
            let mut header = [0u8; 7];
            s.read_exact(&mut header).await.ok()?;
            assert_eq!(header[0], 0x04);
            let pad = u16::from_be_bytes([header[3], header[4]]) as usize;
            let len = u16::from_be_bytes([header[5], header[6]]) as usize;
            let mut rest = vec![0u8; pad + len];
            s.read_exact(&mut rest).await.ok()?;
            if len == 0 {
                return None;
            }
            return Some(rest[pad..].to_vec());
        }
        // v4/v5/v6-unshaped record.
        let mut header_cipher = [0u8; 23];
        s.read_exact(&mut header_cipher).await.ok()?;
        let header = self.open(&header_cipher);
        assert_eq!(header[0], 0x04, "snell header version");
        let pad = u16::from_be_bytes([header[3], header[4]]) as usize;
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let first = self.first_record;
        self.first_record = false;
        let mut rest = vec![0u8; pad + len + 16];
        s.read_exact(&mut rest).await.ok()?;
        let (mut padding, mut payload_cipher) = (rest[..pad].to_vec(), rest[pad..].to_vec());
        if first && self.version <= 5 {
            // Even-position byte swap between padding and
            // payload cipher (snellv4 first record).
            let n = padding.len().min(payload_cipher.len());
            let mut i = 0;
            while i < n {
                std::mem::swap(&mut padding[i], &mut payload_cipher[i]);
                i += 2;
            }
        }
        if len == 0 {
            return None;
        }
        Some(self.open(&payload_cipher))
    }

    fn encode_record(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.raw() && !self.write_salt_sent {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).unwrap();
            out.extend_from_slice(&salt);
            self.write_salt_sent = true;
            if self.version == 1 {
                self.write_chacha = Some(
                    chacha20poly1305::ChaCha20Poly1305::new_from_slice(&derive_key(
                        &self.psk, &salt, 32,
                    ))
                    .unwrap(),
                );
            } else {
                self.write_cipher = Some(
                    aes_gcm::Aes128Gcm::new_from_slice(&derive_key(&self.psk, &salt, 16)).unwrap(),
                );
            }
        }
        if self.legacy() {
            out.extend_from_slice(&self.seal(&(payload.len() as u16).to_be_bytes()));
            out.extend_from_slice(&self.seal(payload));
            return out;
        }
        if self.raw() {
            out.extend_from_slice(&[0x04, 0, 0, 0, 0]);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.extend_from_slice(payload);
            return out;
        }
        let header = [
            0x04,
            0,
            0,
            0,
            0,
            (payload.len() >> 8) as u8,
            payload.len() as u8,
        ];
        out.extend_from_slice(&self.seal(&header));
        out.extend_from_slice(&self.seal(payload));
        out
    }
}

async fn snell_server(version: i64, mode: &'static str, psk: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut conn = SnellServerConn::new(version, mode, psk);
                let Some(request) = conn.read_record(&mut s).await else {
                    return;
                };
                assert_eq!(request[0], 0x01, "snell request version");
                let command = request[1];
                // ReplyTunnel = 0.
                let reply = conn.encode_record(&[0]);
                s.write_all(&reply).await.unwrap();
                if command == 6 {
                    // UDP: echo each packet back with response addr.
                    while let Some(record) = conn.read_record(&mut s).await {
                        assert_eq!(record[0], 0x01);
                        // Parse [0x01, addr, payload]; reply
                        // [0x04, ip, port, payload].
                        let (host, port, payload) = parse_snell_udp(&record[1..]);
                        let mut response = vec![0x04];
                        response.extend_from_slice(&host);
                        response.extend_from_slice(&port.to_be_bytes());
                        response.extend_from_slice(&payload);
                        let encoded = conn.encode_record(&response);
                        if s.write_all(&encoded).await.is_err() {
                            return;
                        }
                    }
                } else {
                    while let Some(record) = conn.read_record(&mut s).await {
                        let encoded = conn.encode_record(&record);
                        if s.write_all(&encoded).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

fn parse_snell_udp(data: &[u8]) -> ([u8; 4], u16, Vec<u8>) {
    if data[0] == 0 {
        assert_eq!(data[1], 0x04);
        let host = [data[2], data[3], data[4], data[5]];
        let port = u16::from_be_bytes([data[6], data[7]]);
        (host, port, data[8..].to_vec())
    } else {
        let len = data[0] as usize;
        let port = u16::from_be_bytes([data[1 + len], data[2 + len]]);
        ([127, 0, 0, 1], port, data[3 + len..].to_vec())
    }
}

#[tokio::test]
async fn snell_versions_tcp_echo() {
    for (version, mode) in [
        (1, ""),
        (2, ""),
        (3, ""),
        (4, ""),
        (5, ""),
        (6, "unshaped"),
        (6, "unsafe-raw"),
    ] {
        let psk = "snell-psk-123456";
        let server = snell_server(version, mode, psk).await;
        let mode_json = if mode.is_empty() {
            String::new()
        } else {
            format!(r#","mode":"{mode}""#)
        };
        let (_, mixed) = run_config(format!(
            r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":{version},"psk":"{psk}"{mode_json}}}"#
        ))
        .await;
        let payload = format!("snell-v{version}-{mode}-payload");
        assert_eq!(
            socks5_echo(mixed, 443, payload.as_bytes()).await,
            payload.as_bytes(),
            "snell v{version} {mode}"
        );
    }
}

#[tokio::test]
async fn snell_udp_echo() {
    for version in [3, 4, 6] {
        let psk = "snell-psk-123456";
        let server = snell_server(version, if version == 6 { "unshaped" } else { "" }, psk).await;
        let mode_json = if version == 6 {
            r#","mode":"unshaped""#
        } else {
            ""
        };
        let (engine, _) = run_config(format!(
            r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":{version},"psk":"{psk}"{mode_json}}}"#
        ))
        .await;
        let (dst, data) = udp_round_trip(
            &engine,
            UdpAddr::new("127.0.0.1".to_string(), 5353),
            b"snell-udp",
        )
        .await;
        assert_eq!(dst.port, 5353);
        assert_eq!(data, b"snell-udp", "snell v{version} udp");
    }
}

#[tokio::test]
async fn snell_obfs_http_echo() {
    // simple-obfs http: client sends GET upgrade + first record
    // as body; server replies HTTP 101 then records.
    let psk = "snell-psk-123456";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let header = read_until(&mut s, b"\r\n\r\n").await;
                let text = String::from_utf8_lossy(&header).into_owned();
                assert!(
                    text.starts_with("GET http://example.com/ HTTP/1.1\r\n"),
                    "{text}"
                );
                assert!(text.contains("Upgrade: websocket"), "{text}");
                s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await
                    .unwrap();
                let mut conn = SnellServerConn::new(4, "", psk);
                let Some(_request) = conn.read_record(&mut s).await else {
                    return;
                };
                let reply = conn.encode_record(&[0]);
                s.write_all(&reply).await.unwrap();
                while let Some(record) = conn.read_record(&mut s).await {
                    let encoded = conn.encode_record(&record);
                    if s.write_all(&encoded).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let (_, mixed) = run_config(format!(
        r#"{{"type":"snell","tag":"proxy","server":"127.0.0.1","server_port":{server},"version":4,"psk":"{psk}","obfs_mode":"http","obfs_host":"example.com"}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, 443, b"snell-obfs").await, b"snell-obfs");
}

// ---- Naive mock (protocol/naive inbound: h2 CONNECT + padding) ----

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

async fn naive_server() -> (u16, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
        )
        .unwrap();
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let Ok(mut h2) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = h2.accept().await {
                    tokio::spawn(async move {
                        assert_eq!(request.method(), http::Method::CONNECT);
                        assert!(request.headers().contains_key("padding"));
                        let auth = request
                            .headers()
                            .get("proxy-authorization")
                            .map(|v| v.to_str().unwrap().to_string());
                        assert_eq!(auth.as_deref(), Some("Basic dXNlcjpwYXNz"));
                        let authority = request.uri().authority().unwrap().to_string();
                        let response = http::Response::builder()
                            .status(200)
                            .header("padding", "x".repeat(40))
                            .body(())
                            .unwrap();
                        let Ok(mut send) = respond.send_response(response, false) else {
                            return;
                        };
                        let mut body = request.into_body();
                        let mut decoder = PaddingDecoder::new();
                        let mut encode_count = 0usize;
                        let mut uot_buf: Vec<u8> = Vec::new();
                        let is_uot = authority.contains("udp-over-tcp");
                        while let Some(Ok(data)) = body.data().await {
                            let _ = body.flow_control().release_capacity(data.len());
                            let decoded = decoder.decode(&data);
                            if is_uot {
                                // UoT v2: [0][socksaddr] then
                                // [addr][u16 len][payload] packets;
                                // echo packet back.
                                uot_buf.extend_from_slice(&decoded);
                                if let Some(packet) = take_uot_packet(&mut uot_buf) {
                                    let encoded = padding_encode(&mut encode_count, &packet);
                                    send.reserve_capacity(encoded.len());
                                    let _ = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
                                    if send.send_data(bytes::Bytes::from(encoded), false).is_err() {
                                        return;
                                    }
                                }
                            } else if !decoded.is_empty() {
                                let encoded = padding_encode(&mut encode_count, &decoded);
                                send.reserve_capacity(encoded.len());
                                let _ = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
                                if send.send_data(bytes::Bytes::from(encoded), false).is_err() {
                                    return;
                                }
                            }
                        }
                    });
                }
            });
        }
    });
    (port, cert_pem)
}

/// Parse one UoT packet from buf (after request header), return
/// echo frame [addr][len][payload].
fn take_uot_packet(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    // Request header: isConnect(1) + socksaddr. Track with a
    // leading marker: first call strips it if present.
    if buf.first() == Some(&0) && buf.len() > 1 && matches!(buf[1], 1 | 3 | 4) {
        let addr_len = socksaddr_len(&buf[1..])?;
        if buf.len() < 1 + addr_len {
            return None;
        }
        buf.drain(..1 + addr_len);
    }
    // Packet address: sing AddrParser (family 0=v4,1=v6,2=domain).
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
    let packet: Vec<u8> = buf.drain(..addr_len + 2 + len).collect();
    Some(packet)
}

fn socksaddr_len(data: &[u8]) -> Option<usize> {
    match data.first()? {
        1 => Some(7),
        4 => Some(19),
        3 => Some(1 + *data.get(1)? as usize + 2),
        _ => None,
    }
}

#[tokio::test]
async fn naive_h2_connect_and_uot() {
    let (server, cert_pem) = naive_server().await;
    let cert_json = serde_json::to_string(&vec![cert_pem]).unwrap();
    let (engine, mixed) = run_config(format!(
        r#"{{"type":"naive","tag":"proxy","server":"127.0.0.1","server_port":{server},
            "username":"user","password":"pass",
            "udp_over_tcp":{{"enabled":true,"version":2}},
            "tls":{{"enabled":true,"server_name":"localhost","certificate":{cert_json}}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, 443, b"naive-tcp-payload").await,
        b"naive-tcp-payload"
    );
    let (dst, data) = udp_round_trip(
        &engine,
        UdpAddr::new("127.0.0.1".to_string(), 5353),
        b"naive-udp",
    )
    .await;
    assert_eq!(dst.port, 5353);
    assert_eq!(data, b"naive-udp");
}

// ---- Hysteria v1 mock (sing-quic hysteria) ----

async fn hysteria1_server(obfs: Option<&'static str>) -> u16 {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
        )
        .unwrap();
    tls_config.alpn_protocols = vec![b"hysteria".to_vec()];
    tls_config.max_early_data_size = u32::MAX;
    let quic_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    let mut quic_config = quic_config;
    quic_config.transport_config(Arc::new(transport));
    let endpoint = match obfs {
        Some(key) => {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let runtime = quinn::default_runtime().unwrap();
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(quic_config),
                Arc::new(transport::quic::XPlusSocket {
                    socket: Arc::new(transport::quic::UdpSocketWrapper(Arc::new(
                        tokio::net::UdpSocket::from_std(socket).unwrap(),
                    ))),
                    key: key.as_bytes().to_vec(),
                }),
                runtime,
            )
            .unwrap()
        }
        None => quinn::Endpoint::server(quic_config, "127.0.0.1:0".parse().unwrap()).unwrap(),
    };
    let port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                // Datagram echo: swap nothing, send back as-is
                // (session/host/port already name the target).
                let datagram_conn = conn.clone();
                tokio::spawn(async move {
                    while let Ok(data) = datagram_conn.read_datagram().await {
                        let _ = datagram_conn.send_datagram(data);
                    }
                });
                let mut first = true;
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let is_control = first;
                    first = false;
                    tokio::spawn(async move {
                        if is_control {
                            // ClientHello: ver + send + recv +
                            // authlen + auth.
                            let mut head = [0u8; 19];
                            if recv.read_exact(&mut head).await.is_err() {
                                return;
                            }
                            assert_eq!(head[0], 3);
                            let auth_len = u16::from_be_bytes([head[17], head[18]]) as usize;
                            let mut auth = vec![0u8; auth_len];
                            recv.read_exact(&mut auth).await.unwrap();
                            assert_eq!(auth, b"hy1-auth");
                            // ServerHello ok + bps + msg.
                            let mut hello = vec![1u8];
                            hello.extend_from_slice(&12_500_000u64.to_be_bytes());
                            hello.extend_from_slice(&12_500_000u64.to_be_bytes());
                            hello.extend_from_slice(&0u16.to_be_bytes());
                            send.write_all(&hello).await.unwrap();
                            // Hold control stream open.
                            let mut buf = [0u8; 64];
                            while matches!(recv.read(&mut buf).await, Ok(Some(_))) {}
                            return;
                        }
                        // ClientRequest: udp + hostlen + host + port.
                        let mut head = [0u8; 3];
                        if recv.read_exact(&mut head).await.is_err() {
                            return;
                        }
                        let udp = head[0] == 1;
                        let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
                        let mut rest = vec![0u8; host_len + 2];
                        recv.read_exact(&mut rest).await.unwrap();
                        if udp {
                            // ServerResponse ok + session 7 + msg.
                            let mut response = vec![1u8];
                            response.extend_from_slice(&7u32.to_be_bytes());
                            response.extend_from_slice(&0u16.to_be_bytes());
                            send.write_all(&response).await.unwrap();
                            let mut buf = [0u8; 64];
                            while matches!(recv.read(&mut buf).await, Ok(Some(_))) {}
                            return;
                        }
                        // TCP echo. Official serverConn prepends
                        // ServerResponse ([ok][sessionID u32]
                        // [msgLen u16][msg]) lazily on first write;
                        // client strips it before payload.
                        let mut buf = [0u8; 4096];
                        let mut responded = false;
                        loop {
                            match recv.read(&mut buf).await {
                                Ok(Some(n)) => {
                                    if !responded {
                                        responded = true;
                                        if send.write_all(&[1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                                            return;
                                        }
                                    }
                                    if send.write_all(&buf[..n]).await.is_err() {
                                        return;
                                    }
                                }
                                _ => return,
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
#[ignore]
async fn hysteria1_tcp_udp_real_quic() {
    udp_gate();
    for obfs in [None, Some("xplus-secret")] {
        let server = hysteria1_server(obfs).await;
        let obfs_json = obfs
            .map(|o| format!(r#","obfs":"{o}""#))
            .unwrap_or_default();
        let (engine, mixed) = run_config(format!(
            r#"{{"type":"hysteria","tag":"proxy","server":"127.0.0.1","server_port":{server},
                "up_mbps":100,"down_mbps":100,"auth_str":"hy1-auth"{obfs_json},
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
        ))
        .await;
        assert_eq!(
            socks5_echo(mixed, 443, b"hy1-tcp").await,
            b"hy1-tcp",
            "obfs {obfs:?}"
        );
        let (dst, data) = udp_round_trip(
            &engine,
            UdpAddr::new("127.0.0.1".to_string(), 5353),
            b"hy1-udp",
        )
        .await;
        assert_eq!(dst.port, 5353);
        assert_eq!(data, b"hy1-udp", "obfs {obfs:?}");
    }
}

#[tokio::test]
#[ignore]
async fn naive_quic_h3_real_quic() {
    udp_gate();
    // h3 CONNECT server with naive padding.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
        )
        .unwrap();
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    tls_config.max_early_data_size = u32::MAX;
    let quic_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(quic_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((request, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        assert_eq!(request.method(), http::Method::CONNECT);
                        assert!(request.headers().contains_key("padding"));
                        let response = http::Response::builder()
                            .status(200)
                            .header("padding", "x".repeat(40))
                            .body(())
                            .unwrap();
                        if stream.send_response(response).await.is_err() {
                            return;
                        }
                        let (mut send_half, mut recv_half) = stream.split();
                        let mut decoder = PaddingDecoder::new();
                        let mut encode_count = 0usize;
                        loop {
                            match recv_half.recv_data().await {
                                Ok(Some(mut data)) => {
                                    use bytes::Buf;
                                    let bytes = data.copy_to_bytes(data.remaining());
                                    let decoded = decoder.decode(&bytes);
                                    if !decoded.is_empty() {
                                        let encoded = padding_encode(&mut encode_count, &decoded);
                                        if send_half
                                            .send_data(bytes::Bytes::from(encoded))
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                    }
                                }
                                _ => return,
                            }
                        }
                    });
                }
            });
        }
    });
    let cert_json = serde_json::to_string(&vec![cert_pem]).unwrap();
    let (_, mixed) = run_config(format!(
        r#"{{"type":"naive","tag":"proxy","server":"127.0.0.1","server_port":{server},
            "username":"user","password":"pass","quic":true,
            "tls":{{"enabled":true,"server_name":"localhost","certificate":{cert_json}}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, 443, b"naive-quic").await, b"naive-quic");
}

// ---- tor / bridge / shadowsocksr + links ----

#[tokio::test]
async fn tor_bridge_dial_errors_and_ssr_rejected() {
    for outbound in [
        // executable_path selects the external tor process
        // backend; a nonexistent binary fails explicitly at
        // spawn. A bare tor outbound would bootstrap Arti
        // (network), which tests must not do.
        r#"{"type":"tor","tag":"proxy","executable_path":"/nonexistent/tor"}"#.to_string(),
    ] {
        let (engine, _) = run_config(outbound).await;
        let target = Target {
            host: "127.0.0.1".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "in".into(),
            meta: Default::default(),
        };
        let err = match engine.dial(&target).await {
            Ok(_) => panic!("dial should fail"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("tor") || err.contains("bridge"),
            "explicit error: {err}"
        );
    }
    // Bridge: the Linux backend starts eagerly with the
    // outbound lifecycle; without CAP_NET_ADMIN startup fails
    // explicitly, with it L4 dial errors (L3 only).
    {
        let config = r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"bridge","tag":"proxy","interface":"eth0"},{"type":"direct","tag":"direct"}],
            "route":{"final":"proxy"}}"#;
        let engine = engine(config);
        match engine.start_inbounds().await {
            Err(error) => assert!(
                error.to_string().contains("bridge"),
                "explicit bridge start error: {error}"
            ),
            Ok(_) => {
                let target = Target {
                    host: "127.0.0.1".into(),
                    port: 443,
                    network: "tcp".into(),
                    inbound: "in".into(),
                    meta: Default::default(),
                };
                let err = match engine.dial(&target).await {
                    Ok(_) => panic!("bridge dial should fail"),
                    Err(e) => e.to_string(),
                };
                assert!(err.contains("bridge"), "explicit error: {err}");
            }
        }
    }
    let err = option::parse(
        r#"{"outbounds":[{"type":"shadowsocksr","tag":"x","server":"127.0.0.1","server_port":443}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("ShadowsocksR is deprecated and removed in sing-box 1.6.0"),
        "{err}"
    );
}
