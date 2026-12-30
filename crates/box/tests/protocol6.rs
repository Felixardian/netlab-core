//! Transport/TLS long-tail batch: REALITY, uTLS shapes, ECH,
//! TLS fields, grpc/httpupgrade/http/xhttp/quic transports,
//! multiplex (smux/yamux/h2mux), ws early data, vision padding,
//! vless encryption (SBR extension).
//!
//! Servers are self-implementations of the official wire formats
//! (common/tls/reality_client.go, transport/v2ray*, sing-mux,
//! sing-vmess vision, SBR protocol/vless/encryption). Passing here
//! proves self-consistency against those formats, not interop with
//! a real Xray/sing-box server.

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

async fn socks5_connect(mixed_port: u16, target_port: u16) -> TcpStream {
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        socks5_connect_inner(mixed_port, target_port),
    )
    .await
    .expect("socks5 connect timeout")
}

async fn socks5_connect_inner(mixed_port: u16, target_port: u16) -> TcpStream {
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
    s
}

async fn socks5_echo(mixed_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = socks5_connect(mixed_port, target_port).await;
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(std::time::Duration::from_secs(30), s.read_exact(&mut out))
        .await
        .expect("echo timeout")
        .unwrap();
    out
}

async fn udp_echo_server() -> u16 {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    port
}

async fn socks5_udp_echo(mixed_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0]);
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut head = [0u8; 10];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0, "socks udp associate failed");
    let bind = std::net::SocketAddr::from((
        [head[4], head[5], head[6], head[7]],
        u16::from_be_bytes([head[8], head[9]]),
    ));
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&target_port.to_be_bytes());
    packet.extend_from_slice(payload);
    udp.send_to(&packet, bind).await.unwrap();
    let mut buf = [0u8; 65535];
    let n = tokio::time::timeout(std::time::Duration::from_secs(15), udp.recv(&mut buf))
        .await
        .expect("socks udp echo timeout")
        .unwrap();
    assert!(n > 10 && buf[3] == 1, "socks udp reply header {buf:?}");
    buf[10..n].to_vec()
}

async fn run_config(outbound_json: String) -> u16 {
    let config = format!(
        r#"{{"log":{{"level":"debug"}},"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{outbound_json},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let options = option::parse(&config).unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    addrs["in"].port()
}

// Stream replaying a buffered prefix first (http head leftover).
struct PrefixedStream {
    prefix: std::collections::VecDeque<u8>,
    inner: TcpStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let chunk: Vec<u8> = self.prefix.drain(..n).collect();
            buf.put_slice(&chunk);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Read a vless request header from `s`, reply [0,0], then echo.
/// Returns the flow addon if present.
async fn vless_serve_echo<S>(s: &mut S) -> Option<String>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut head = [0u8; 18];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0, "vless version");
    let addons_len = head[17] as usize;
    let mut addons = vec![0u8; addons_len];
    s.read_exact(&mut addons).await.unwrap();
    let flow = if addons_len > 2 {
        Some(String::from_utf8_lossy(&addons[2..]).to_string())
    } else {
        None
    };
    let mut cmd = [0u8; 3];
    s.read_exact(&mut cmd).await.unwrap();
    assert_eq!(cmd[0], 1, "vless command tcp");
    let mut atyp = [0u8; 1];
    s.read_exact(&mut atyp).await.unwrap();
    match atyp[0] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await.unwrap();
        }
        2 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.unwrap();
            let mut a = vec![0u8; l[0] as usize];
            s.read_exact(&mut a).await.unwrap();
        }
        3 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await.unwrap();
        }
        other => panic!("vless atyp {other}"),
    }
    s.write_all(&[0, 0]).await.unwrap();
    flow
}

async fn echo_loop<S>(s: &mut S)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut buf = [0u8; 8192];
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

const UUID: &str = "11111111-2222-3333-4444-555555555555";

fn b64url(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(T[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(T[n as usize & 63] as char);
        }
    }
    out
}

// ---------- REALITY mock server ----------
//
// Server side of common/tls/reality_client.go: decrypt the session
// ID with HKDF(ECDH(server_priv, client_key_share)) and check
// version/time/short_id, then a TLS 1.3 server flight whose leaf
// certificate is ed25519 with signature = HMAC-SHA512(auth_key,
// ed25519_pubkey). App data echoes inside TLS records; the vless
// header inside is consumed first.

fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
    let mut out = vec![0u8; len];
    hk.expand(info, &mut out).unwrap();
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut k = key.to_vec();
    if k.len() > 64 {
        k = sha2::Sha256::digest(&k).to_vec();
    }
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = sha2::Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner = inner.finalize();
    let mut outer = sha2::Sha256::new();
    outer.update(&opad);
    outer.update(inner);
    outer.finalize().to_vec()
}

fn expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    let full_label = format!("tls13 {label}");
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let hk = hkdf::Hkdf::<sha2::Sha256>::from_prk(secret).unwrap();
    let mut out = vec![0u8; len];
    hk.expand(&info, &mut out).unwrap();
    out
}

fn derive_secret(secret: &[u8], label: &str, transcript: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let hash = if transcript.is_empty() {
        sha2::Sha256::digest(b"").to_vec()
    } else {
        sha2::Sha256::digest(transcript).to_vec()
    };
    expand_label(secret, label, &hash, 32)
}

fn aead_seal(key: &[u8], iv: &[u8], seq: u64, header: &[u8], plain: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(iv);
    for i in 0..8 {
        nonce[11 - i] ^= (seq >> (i * 8)) as u8;
    }
    aes_gcm::Aes128Gcm::new_from_slice(key)
        .unwrap()
        .encrypt(
            aes_gcm::Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: header,
            },
        )
        .unwrap()
}

fn aead_open(key: &[u8], iv: &[u8], seq: u64, header: &[u8], cipher: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(iv);
    for i in 0..8 {
        nonce[11 - i] ^= (seq >> (i * 8)) as u8;
    }
    aes_gcm::Aes128Gcm::new_from_slice(key)
        .unwrap()
        .decrypt(
            aes_gcm::Nonce::from_slice(&nonce),
            Payload {
                msg: cipher,
                aad: header,
            },
        )
        .ok()
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// Minimal ed25519 leaf cert; signature field carries the REALITY
/// HMAC instead of a real signature (as Xray does).
fn reality_cert(ed_pub: &[u8], hmac_sig: &[u8]) -> Vec<u8> {
    let alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
    let name = der_tlv(
        0x30,
        &der_tlv(
            0x31,
            &der_tlv(
                0x30,
                &[
                    der_tlv(0x06, &[0x55, 0x04, 0x03]),
                    der_tlv(0x0c, b"example.com"),
                ]
                .concat(),
            ),
        ),
    );
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let mut spki_content = alg.clone();
    let mut bit = vec![0u8];
    bit.extend_from_slice(ed_pub);
    spki_content.extend_from_slice(&der_tlv(0x03, &bit));
    let spki = der_tlv(0x30, &spki_content);
    let mut tbs_content = Vec::new();
    tbs_content.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[2])));
    tbs_content.extend_from_slice(&der_tlv(0x02, &[1]));
    tbs_content.extend_from_slice(&alg);
    tbs_content.extend_from_slice(&name);
    tbs_content.extend_from_slice(&validity);
    tbs_content.extend_from_slice(&name);
    tbs_content.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_content);
    let mut sig_bit = vec![0u8];
    sig_bit.extend_from_slice(hmac_sig);
    let mut cert_content = tbs;
    cert_content.extend_from_slice(&alg);
    cert_content.extend_from_slice(&der_tlv(0x03, &sig_bit));
    der_tlv(0x30, &cert_content)
}

struct RealityServer {
    port: u16,
    public_key_b64: String,
    seen: Arc<tokio::sync::Mutex<Vec<String>>>,
}

async fn reality_server(short_id: [u8; 8]) -> RealityServer {
    let server_secret = x25519_dalek::StaticSecret::from([42u8; 32]);
    let server_public = x25519_dalek::PublicKey::from(&server_secret);
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_task = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let secret = server_secret.clone();
            let seen = seen_task.clone();
            tokio::spawn(async move {
                let _ = reality_handle(&mut s, &secret, short_id, &seen).await;
            });
        }
    });
    RealityServer {
        port,
        public_key_b64: b64url(server_public.as_bytes()),
        seen,
    }
}

async fn read_record(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    s.read_exact(&mut header).await.ok()?;
    let len = ((header[3] as usize) << 8) | header[4] as usize;
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).await.ok()?;
    Some((header[0], payload))
}

async fn reality_handle(
    s: &mut TcpStream,
    server_secret: &x25519_dalek::StaticSecret,
    short_id: [u8; 8],
    seen: &Arc<tokio::sync::Mutex<Vec<String>>>,
) -> Option<()> {
    use sha2::Digest;
    let (ct, hello) = read_record(s).await?;
    if ct != 22 {
        return None;
    }
    // Parse ClientHello: find random, session id, x25519 key share.
    let random = &hello[6..38];
    let sid_len = hello[38] as usize;
    let session_id = hello[39..39 + sid_len].to_vec();
    let mut pos = 39 + sid_len;
    let ciphers_len = ((hello[pos] as usize) << 8) | hello[pos + 1] as usize;
    pos += 2 + ciphers_len;
    let compression_len = hello[pos] as usize;
    pos += 1 + compression_len;
    let ext_len = ((hello[pos] as usize) << 8) | hello[pos + 1] as usize;
    pos += 2;
    let ext_end = pos + ext_len;
    let mut client_share: Option<[u8; 32]> = None;
    let mut sni = String::new();
    while pos + 4 <= ext_end {
        let ext_type = ((hello[pos] as u16) << 8) | hello[pos + 1] as u16;
        let len = ((hello[pos + 2] as usize) << 8) | hello[pos + 3] as usize;
        let data = &hello[pos + 4..pos + 4 + len];
        match ext_type {
            51 => {
                // client_shares vec16 of (group, vec16 key)
                let mut p = 2;
                while p + 4 <= data.len() {
                    let group = ((data[p] as u16) << 8) | data[p + 1] as u16;
                    let klen = ((data[p + 2] as usize) << 8) | data[p + 3] as usize;
                    if group == 29 && klen == 32 {
                        let mut share = [0u8; 32];
                        share.copy_from_slice(&data[p + 4..p + 4 + 32]);
                        client_share = Some(share);
                    }
                    p += 4 + klen;
                }
            }
            0 if data.len() > 5 => {
                sni = String::from_utf8_lossy(&data[5..]).to_string();
            }
            _ => {}
        }
        pos += 4 + len;
    }
    let client_share = client_share?;
    // REALITY authentication.
    let shared = server_secret.diffie_hellman(&x25519_dalek::PublicKey::from(client_share));
    let auth_key = hkdf_sha256(shared.as_bytes(), &random[..20], b"REALITY", 32);
    let mut aad = hello.clone();
    for b in &mut aad[39..39 + sid_len] {
        *b = 0;
    }
    let plain = {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        aes_gcm::Aes256Gcm::new_from_slice(&auth_key)
            .unwrap()
            .decrypt(
                aes_gcm::Nonce::from_slice(&random[20..32]),
                Payload {
                    msg: &session_id,
                    aad: &aad,
                },
            )
            .ok()?
    };
    // ClientVer: current Xray client version (see tls13.rs;
    // sing-box writes 1.8.2, minClientVer servers divert it).
    if plain[0] != 26 || plain[1] != 10 || plain[2] != 31 {
        seen.lock().await.push("bad-version".into());
        return None;
    }
    let client_time = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    if client_time.abs_diff(now) > 120 {
        seen.lock().await.push("bad-time".into());
        return None;
    }
    if plain[8..16] != short_id {
        seen.lock().await.push("bad-short-id".into());
        return None;
    }
    seen.lock().await.push(format!("ok sni={sni}"));

    // TLS 1.3 server flight, suite TLS_AES_128_GCM_SHA256.
    let eph_secret = x25519_dalek::StaticSecret::from([7u8; 32]);
    let eph_public = x25519_dalek::PublicKey::from(&eph_secret);
    let mut sh_body = vec![0x03, 0x03];
    sh_body.extend_from_slice(&[9u8; 32]);
    sh_body.push(sid_len as u8);
    sh_body.extend_from_slice(&session_id);
    sh_body.extend_from_slice(&[0x13, 0x01, 0]);
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0, 43, 0, 2, 0x03, 0x04]);
    let mut ks = vec![0, 29, 0, 32];
    ks.extend_from_slice(eph_public.as_bytes());
    exts.extend_from_slice(&[0, 51]);
    exts.extend_from_slice(&(ks.len() as u16).to_be_bytes());
    exts.extend_from_slice(&ks);
    sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&exts);
    let mut server_hello = vec![2u8];
    server_hello.extend_from_slice(&(sh_body.len() as u32).to_be_bytes()[1..]);
    server_hello.extend_from_slice(&sh_body);
    let mut record = vec![22, 0x03, 0x03];
    record.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&server_hello);
    s.write_all(&record).await.ok()?;

    let mut transcript = hello.clone();
    transcript.extend_from_slice(&server_hello);
    let ecdhe = eph_secret.diffie_hellman(&x25519_dalek::PublicKey::from(client_share));
    let zeros = vec![0u8; 32];
    let early = hkdf::Hkdf::<sha2::Sha256>::extract(Some(&zeros), &zeros)
        .0
        .to_vec();
    let derived = derive_secret(&early, "derived", &[]);
    let handshake_secret = hkdf::Hkdf::<sha2::Sha256>::extract(Some(&derived), ecdhe.as_bytes())
        .0
        .to_vec();
    let client_hs = derive_secret(&handshake_secret, "c hs traffic", &transcript);
    let server_hs = derive_secret(&handshake_secret, "s hs traffic", &transcript);
    let server_key = expand_label(&server_hs, "key", &[], 16);
    let server_iv = expand_label(&server_hs, "iv", &[], 12);
    let client_key = expand_label(&client_hs, "key", &[], 16);
    let client_iv = expand_label(&client_hs, "iv", &[], 12);

    // EncryptedExtensions + Certificate + CertificateVerify + Finished.
    let ed_seed = [3u8; 32];
    let ed_pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&ed_seed).unwrap();
    use ring::signature::KeyPair;
    let ed_pub = ed_pair.public_key().as_ref().to_vec();
    let hmac_sig = {
        // HMAC-SHA512(auth_key, ed_pub)
        let mut k = auth_key.clone();
        k.resize(128, 0);
        let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        let mut inner = sha2::Sha512::new();
        inner.update(&ipad);
        inner.update(&ed_pub);
        let inner = inner.finalize();
        let mut outer = sha2::Sha512::new();
        outer.update(&opad);
        outer.update(inner);
        outer.finalize().to_vec()
    };
    let cert = reality_cert(&ed_pub, &hmac_sig);
    let mut flight = Vec::new();
    flight.extend_from_slice(&[8, 0, 0, 2, 0, 0]); // EncryptedExtensions
    transcript.extend_from_slice(&[8, 0, 0, 2, 0, 0]);
    let mut cert_body = vec![0u8];
    let mut list = Vec::new();
    list.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
    list.extend_from_slice(&cert);
    list.extend_from_slice(&[0, 0]);
    cert_body.extend_from_slice(&(list.len() as u32).to_be_bytes()[1..]);
    cert_body.extend_from_slice(&list);
    let mut cert_msg = vec![11u8];
    cert_msg.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
    cert_msg.extend_from_slice(&cert_body);
    flight.extend_from_slice(&cert_msg);
    transcript.extend_from_slice(&cert_msg);
    // CertificateVerify (ed25519, scheme 0x0807) — reality client
    // skips verification when HMAC matches, but send a real one.
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&sha2::Sha256::digest(&transcript));
    let signature = ed_pair.sign(&signed);
    let mut cv_body = vec![0x08, 0x07];
    cv_body.extend_from_slice(&(signature.as_ref().len() as u16).to_be_bytes());
    cv_body.extend_from_slice(signature.as_ref());
    let mut cv_msg = vec![15u8];
    cv_msg.extend_from_slice(&(cv_body.len() as u32).to_be_bytes()[1..]);
    cv_msg.extend_from_slice(&cv_body);
    flight.extend_from_slice(&cv_msg);
    transcript.extend_from_slice(&cv_msg);
    let finished_key = expand_label(&server_hs, "finished", &[], 32);
    let verify = hmac_sha256(&finished_key, &sha2::Sha256::digest(&transcript));
    let mut fin_msg = vec![20u8, 0, 0, 32];
    fin_msg.extend_from_slice(&verify);
    flight.extend_from_slice(&fin_msg);
    transcript.extend_from_slice(&fin_msg);

    let mut inner = flight;
    inner.push(22);
    let header = [
        23,
        0x03,
        0x03,
        ((inner.len() + 16) >> 8) as u8,
        (inner.len() + 16) as u8,
    ];
    let sealed = aead_seal(&server_key, &server_iv, 0, &header, &inner);
    s.write_all(&[20, 0x03, 0x03, 0, 1, 1]).await.ok()?;
    s.write_all(&header).await.ok()?;
    s.write_all(&sealed).await.ok()?;

    // App secrets.
    let derived = derive_secret(&handshake_secret, "derived", &[]);
    let master = hkdf::Hkdf::<sha2::Sha256>::extract(Some(&derived), &zeros)
        .0
        .to_vec();
    let client_app = derive_secret(&master, "c ap traffic", &transcript);
    let server_app = derive_secret(&master, "s ap traffic", &transcript);
    let c_app_key = expand_label(&client_app, "key", &[], 16);
    let c_app_iv = expand_label(&client_app, "iv", &[], 12);
    let s_app_key = expand_label(&server_app, "key", &[], 16);
    let s_app_iv = expand_label(&server_app, "iv", &[], 12);

    // Read client Finished (CCS + encrypted), then app records.
    let mut client_seq = 0u64;
    let mut app_seq = 0u64;
    let mut server_seq = 0u64;
    let mut plain_buf: Vec<u8> = Vec::new();
    let mut vless_done = false;
    loop {
        let (ct, payload) = read_record(s).await?;
        if ct == 20 {
            continue;
        }
        if ct != 23 {
            return None;
        }
        let header = [
            23,
            0x03,
            0x03,
            (payload.len() >> 8) as u8,
            payload.len() as u8,
        ];
        // First encrypted record is client Finished under hs keys.
        let plain = if client_seq == 0 {
            let p = aead_open(&client_key, &client_iv, 0, &header, &payload)?;
            client_seq += 1;
            if p.last() == Some(&22) {
                continue;
            }
            p
        } else {
            let p = aead_open(&c_app_key, &c_app_iv, app_seq, &header, &payload)?;
            app_seq += 1;
            p
        };
        let (content, _inner_type) = plain.split_at(plain.len() - 1);
        plain_buf.extend_from_slice(content);
        if !vless_done {
            // Consume vless header once fully buffered.
            if plain_buf.len() < 18 {
                continue;
            }
            let addons_len = plain_buf[17] as usize;
            if plain_buf.len() < 18 + addons_len + 3 + 1 {
                continue;
            }
            let atyp = plain_buf[18 + addons_len + 3];
            let addr_len = match atyp {
                1 => 4,
                2 => 1 + plain_buf[18 + addons_len + 4] as usize,
                3 => 16,
                _ => return None,
            };
            let header_len = 18 + addons_len + 3 + 1 + addr_len;
            if plain_buf.len() < header_len {
                continue;
            }
            plain_buf.drain(..header_len);
            vless_done = true;
            // vless response header [0,0]
            let mut inner = vec![0, 0];
            inner.push(23);
            let header = [
                23,
                0x03,
                0x03,
                ((inner.len() + 16) >> 8) as u8,
                (inner.len() + 16) as u8,
            ];
            let sealed = aead_seal(&s_app_key, &s_app_iv, server_seq, &header, &inner);
            server_seq += 1;
            s.write_all(&header).await.ok()?;
            s.write_all(&sealed).await.ok()?;
        }
        if vless_done && !plain_buf.is_empty() {
            let mut inner = plain_buf.clone();
            plain_buf.clear();
            inner.push(23);
            let header = [
                23,
                0x03,
                0x03,
                ((inner.len() + 16) >> 8) as u8,
                (inner.len() + 16) as u8,
            ];
            let sealed = aead_seal(&s_app_key, &s_app_iv, server_seq, &header, &inner);
            server_seq += 1;
            s.write_all(&header).await.ok()?;
            s.write_all(&sealed).await.ok()?;
        }
    }
}

#[tokio::test]
async fn reality_vless_echo_and_wrong_short_id() {
    let echo = echo_server().await;
    let server = reality_server([0x01, 0x23, 0xab, 0xcd, 0, 0, 0, 0]).await;
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"example.com",
                    "utls":{{"enabled":true,"fingerprint":"chrome"}},
                    "reality":{{"enabled":true,"public_key":"{}","short_id":"0123abcd"}}}}}}"#,
        server.port, server.public_key_b64
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"hello reality").await,
        b"hello reality"
    );
    assert!(
        server.seen.lock().await.iter().any(|s| s.starts_with("ok")),
        "server did not verify reality auth: {:?}",
        server.seen.lock().await
    );

    // Wrong short_id: server rejects (drops), echo must fail.
    let mixed_bad = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"example.com",
                    "utls":{{"enabled":true,"fingerprint":"chrome"}},
                    "reality":{{"enabled":true,"public_key":"{}","short_id":"deadbeef"}}}}}}"#,
        server.port, server.public_key_b64
    ))
    .await;
    // Dial fails at the reality handshake, so socks connect itself
    // must not succeed.
    let mut s = TcpStream::connect(("127.0.0.1", mixed_bad)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    let read =
        tokio::time::timeout(std::time::Duration::from_secs(5), s.read_exact(&mut head)).await;
    assert!(
        read.is_err() || read.unwrap().is_err() || head[1] != 0,
        "wrong short_id connected"
    );
    assert!(server.seen.lock().await.iter().any(|s| s == "bad-short-id"));
}

// ---------- uTLS shapes + TLS fields ----------

fn parse_client_hello(hello: &[u8]) -> (Vec<u16>, Vec<u16>) {
    let sid_len = hello[38] as usize;
    let mut pos = 39 + sid_len;
    let ciphers_len = ((hello[pos] as usize) << 8) | hello[pos + 1] as usize;
    pos += 2;
    let mut ciphers = Vec::new();
    for i in (0..ciphers_len).step_by(2) {
        ciphers.push(((hello[pos + i] as u16) << 8) | hello[pos + i + 1] as u16);
    }
    pos += ciphers_len;
    let compression_len = hello[pos] as usize;
    pos += 1 + compression_len;
    let ext_len = ((hello[pos] as usize) << 8) | hello[pos + 1] as usize;
    pos += 2;
    let end = pos + ext_len;
    let mut extensions = Vec::new();
    while pos + 4 <= end {
        extensions.push(((hello[pos] as u16) << 8) | hello[pos + 1] as u16);
        let len = ((hello[pos + 2] as usize) << 8) | hello[pos + 3] as usize;
        pos += 4 + len;
    }
    (ciphers, extensions)
}

async fn capture_hello(fingerprint: &str) -> (Vec<u16>, Vec<u16>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            if let Some((_, hello)) = read_record(&mut s).await {
                let _ = tx.send(parse_client_hello(&hello));
            }
        }
    });
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{port},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"example.com","insecure":true,
                    "utls":{{"enabled":true,"fingerprint":"{fingerprint}"}}}}}}"#
    ))
    .await;
    let mut s = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    let _ = s.read_exact(&mut r).await;
    s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(30), rx)
        .await
        .expect("hello capture timeout")
        .unwrap()
}

/// Like capture_hello, but returns None when no ClientHello
/// arrives (explicit pre-handshake error fingerprints).
async fn capture_hello_opt(fingerprint: &str) -> Option<(Vec<u16>, Vec<u16>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            if let Some((_, hello)) = read_record(&mut s).await {
                let _ = tx.send(parse_client_hello(&hello));
            }
        }
    });
    let json = format!(
        r#"{{"outbounds":[{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{port},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"example.com","insecure":true,
                    "utls":{{"enabled":true,"fingerprint":"{fingerprint}"}}}}}}]}}"#
    );
    let err = option::parse(&json).unwrap_err().to_string();
    assert!(
        err.contains(fingerprint) && err.contains("TLS 1.2-only"),
        "{err}"
    );

    // The config no longer starts a listener. Also exercise callers that
    // construct TlsOptions directly, using a real loopback TCP connection.
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let tls = common::TlsOptions {
        enabled: true,
        server_name: Some("example.com".into()),
        insecure: true,
        utls: Some(common::UtlsOptions {
            enabled: true,
            fingerprint: fingerprint.into(),
        }),
        ..Default::default()
    };
    let error = match tls::tls::tls_wrap(Box::pin(stream), &tls, "127.0.0.1").await {
        Ok(_) => panic!("unsupported profile connected"),
        Err(e) => e.to_string(),
    };
    assert!(error.contains("TLS 1.2-only"), "{error}");
    tokio::time::timeout(std::time::Duration::from_secs(3), rx)
        .await
        .expect("rejected connection must close")
        .ok()
}

#[tokio::test]
async fn utls_fingerprint_shapes() {
    // Catalogue shapes (batch 2; per-parrot structure is
    // asserted in tls utls_structure tests): cipher/
    // extension ordering and GREASE presence per family.
    let (chrome_ciphers, chrome_exts) = capture_hello("chrome").await;
    assert!(
        chrome_ciphers.iter().any(|c| c & 0x0f0f == 0x0a0a),
        "chrome GREASE cipher missing: {chrome_ciphers:04x?}"
    );
    assert!(chrome_exts.contains(&51) && chrome_exts.contains(&43));
    let (firefox_ciphers, firefox_exts) = capture_hello("firefox").await;
    assert_ne!(chrome_ciphers, firefox_ciphers);
    assert_ne!(chrome_exts, firefox_exts);
    for fp in [
        "chrome_psk",
        "chrome_psk_shuffle",
        "chrome_padding_psk_shuffle",
        "chrome_pq",
        "chrome_pq_psk",
        "edge",
        "safari",
        "ios",
        "qq",
        "random",
        "randomized",
    ] {
        let (ciphers, exts) = capture_hello(fp).await;
        assert!(ciphers.contains(&0x1301), "{fp} missing TLS1.3 cipher");
        assert!(exts.contains(&51), "{fp} missing key_share");
    }
    // Unknown fingerprint rejected at config time.
    let err = option::parse(
        r#"{"outbounds":[{"type":"vless","tag":"a","server":"x","server_port":443,"uuid":"u",
           "tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"netscape"}}}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("fingerprint"), "{err}");
}

#[tokio::test]
async fn remapped_utls_fingerprint_shapes() {
    // Assert actual catalogue markers for the two remapped aliases.
    for fp in ["android", "360"] {
        let (ciphers, exts) = capture_hello(fp).await;
        assert!(ciphers.contains(&0x1301) && exts.contains(&51) && exts.contains(&43));
        assert_eq!(exts.contains(&30032), fp == "360");
        assert_eq!(exts.contains(&17613), fp == "android");
        assert_eq!(exts.contains(&65037), fp == "android");
    }
    // The original TLS 1.2-only IDs remain explicit zero-write failures.
    for fp in ["android_11_ok_http", "360_7_5"] {
        assert!(
            capture_hello_opt(fp).await.is_none(),
            "{fp} must not send an approximate ClientHello"
        );
    }
}

#[allow(deprecated)]
async fn tls_vless_server() -> (u16, Vec<u8>, String, String) {
    // Returns (port, cert_der, cert_pem, key_pem).
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().to_vec();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(s).await {
                    vless_serve_echo(&mut tls).await;
                    echo_loop(&mut tls).await;
                }
            });
        }
    });
    (port, cert_der, cert_pem, key_pem)
}

#[tokio::test]
async fn utls_echo_against_rustls_server() {
    let echo = echo_server().await;
    let (server, _, _, _) = tls_vless_server().await;
    for fp in ["chrome", "firefox", "safari"] {
        let mixed = run_config(format!(
            r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true,
                        "utls":{{"enabled":true,"fingerprint":"{fp}"}}}}}}"#
        ))
        .await;
        assert_eq!(
            socks5_echo(mixed, echo, b"utls echo").await,
            b"utls echo",
            "{fp}"
        );
    }
}

fn ech_config_list_b64() -> String {
    // ECHConfigList with one config: version fe0d, id 1, kem 0x0020,
    // public_name example.com.
    let mut contents = vec![1u8];
    contents.extend_from_slice(&0x0020u16.to_be_bytes());
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&[7u8; 32]);
    contents.extend_from_slice(&4u16.to_be_bytes());
    contents.extend_from_slice(&[0, 1, 0, 1]); // kdf 1, aead 1
    contents.push(0); // max_name_length
    contents.push(11);
    contents.extend_from_slice(b"example.com");
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions
    let mut config = vec![0xfe, 0x0d];
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);
    let mut list = (config.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&config);
    // standard base64
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in list.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[tokio::test]
async fn ech_client_hello_wire_format() {
    // Capture the ClientHello: outer SNI must be the ECH
    // public_name, the encrypted_client_hello extension
    // (0xfe0d) present, and the inner server_name must not
    // appear in plaintext. (No ECH server in rustls; HPKE is
    // pinned by the RFC 9180 vector in tls::hpke.)
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let server = listener.local_addr().unwrap().port();
    let capture = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        payload
    });
    let config = format!(
        r#"{{"outbounds":[{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"inner.example.org","insecure":true,
                    "ech":{{"enabled":true,"config":["{}"]}}}}}}]}}"#,
        ech_config_list_b64()
    );
    let options = option::parse(&config).unwrap();
    let tls = match &options.outbounds[0].kind {
        option::OutboundKind::Vless { tls, .. } => tls.clone().unwrap(),
        _ => panic!(),
    };
    let stream = TcpStream::connect(("127.0.0.1", server)).await.unwrap();
    let _ = tls::tls::tls_wrap(Box::pin(stream), &tls, "127.0.0.1").await;
    let hello = capture.await.unwrap();
    let text = String::from_utf8_lossy(&hello);
    assert!(text.contains("example.com"), "outer SNI is public_name");
    assert!(
        !text.contains("inner.example.org"),
        "inner SNI must be encrypted"
    );
    assert!(
        hello.windows(2).any(|w| w == [0xfe, 0x0d]),
        "ECH extension present"
    );
    // Query-only ECH without a DNS query handler (standalone
    // tls_wrap, no engine-installed domain_resolver lookup)
    // errors explicitly instead of silently skipping ECH.
    // (Through the engine, af5348b fetches the config list
    // from the DNS HTTPS record; see crates/dns
    // fetch_ech_config_list.)
    let config = format!(
        r#"{{"outbounds":[{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"example.com",
                    "ech":{{"enabled":true,"query_server_name":"example.com"}}}}}}]}}"#
    );
    let options = option::parse(&config).unwrap();
    let tls = match &options.outbounds[0].kind {
        option::OutboundKind::Vless { tls, .. } => tls.clone().unwrap(),
        _ => panic!(),
    };
    let (a, _b) = tokio::io::duplex(64);
    let err = match tls::tls::tls_wrap(Box::pin(a), &tls, "127.0.0.1").await {
        Ok(_) => panic!("expected error"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("fetch ECH config list for example.com") && err.contains("domain_resolver"),
        "{err}"
    );
    let parsed = tls::tls13::parse_ech_config_list(&[0, 2, 0xfe, 0x0d]);
    assert!(parsed.is_err());
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[allow(deprecated)]
#[tokio::test]
async fn ech_server_decrypts_inner_hello() {
    // Server ECH (common/tls/ech.go): inbound vless+tls with
    // ech keys; client offers ECH (inner SNI localhost, outer
    // public_name example.com). Also: a plain TLS client to
    // the same inbound still works (outer hello replayed into
    // rustls).
    let echo = echo_server().await;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem().replace('\n', "\\n");
    let key_pem = cert.key_pair.serialize_pem().replace('\n', "\\n");
    // X25519 ECH keypair + config (ech_shared.go
    // ECHKeygenDefault shape: id 0, kem 0x0020, suites
    // kdf-sha256 x aes128/aes256/chacha).
    let mut ech_secret = [0u8; 32];
    getrandom::fill(&mut ech_secret).unwrap();
    let ech_private = x25519_dalek::StaticSecret::from(ech_secret);
    let ech_public = x25519_dalek::PublicKey::from(&ech_private);
    let mut contents = vec![0u8];
    contents.extend_from_slice(&0x0020u16.to_be_bytes());
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(ech_public.as_bytes());
    contents.extend_from_slice(&12u16.to_be_bytes());
    for aead in [1u16, 2, 3] {
        contents.extend_from_slice(&1u16.to_be_bytes());
        contents.extend_from_slice(&aead.to_be_bytes());
    }
    contents.push(0); // max_name_length
    contents.push(11);
    contents.extend_from_slice(b"example.com");
    contents.extend_from_slice(&0u16.to_be_bytes());
    let mut ech_config = vec![0xfe, 0x0d];
    ech_config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    ech_config.extend_from_slice(&contents);
    let mut config_list = (ech_config.len() as u16).to_be_bytes().to_vec();
    config_list.extend_from_slice(&ech_config);
    let config_pem = format!(
        "-----BEGIN ECH CONFIGS-----\\n{}\\n-----END ECH CONFIGS-----",
        b64_encode(&config_list)
    );
    let mut key_bytes = (32u16).to_be_bytes().to_vec();
    key_bytes.extend_from_slice(&ech_secret);
    key_bytes.extend_from_slice(&(ech_config.len() as u16).to_be_bytes());
    key_bytes.extend_from_slice(&ech_config);
    let ech_key_pem = format!(
        "-----BEGIN ECH KEYS-----\\n{}\\n-----END ECH KEYS-----",
        b64_encode(&key_bytes)
    );
    let server_config = format!(
        r#"{{"inbounds":[{{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":0,
            "users":[{{"name":"u","uuid":"{UUID}"}}],
            "tls":{{"enabled":true,"server_name":"localhost",
                    "certificate":["{cert_pem}"],"key":["{key_pem}"],
                    "ech":{{"enabled":true,"key":["{ech_key_pem}"]}}}}}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"final":"direct"}}}}"#
    );
    let server_engine = Engine::new(option::parse(&server_config).unwrap());
    let server = server_engine.start_inbounds().await.unwrap()["in"].port();
    // ECH client.
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true,
                    "ech":{{"enabled":true,"config":["{config_pem}"]}}}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"ech server hello").await,
        b"ech server hello",
        "ECH accepted path"
    );
    // Plain TLS client (no ECH offer) to the same inbound.
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"plain tls fallback").await,
        b"plain tls fallback",
        "no-ECH replay path"
    );
    drop(server_engine);
}

#[tokio::test]
async fn tls_fields_implemented_and_unimplemented_listed() {
    let echo = echo_server().await;
    let (server, cert_der, cert_pem, _key_pem) = tls_vless_server().await;
    use sha2::Digest;
    let cert_pin = b64url(&sha2::Sha256::digest(&cert_der));
    // certificate (custom root) + server_name verify, min/max version,
    // cipher_suites, curve_preferences.
    let cert_json = serde_json::to_string(&vec![cert_pem.clone()]).unwrap();
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost","certificate":{cert_json},
                    "min_version":"1.2","max_version":"1.3",
                    "cipher_suites":["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
                    "curve_preferences":["X25519","P256"]}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"tls fields").await, b"tls fields");
    // Pinning by cert sha256 (base64url pin, insecure not needed).
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost",
                    "certificate_sha256":["{cert_pin}"]}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"pinned").await, b"pinned");
    // Wrong pin fails.
    let bad_pin = b64url(&[0u8; 32]);
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost",
                    "certificate_sha256":["{bad_pin}"]}}}}"#
    ))
    .await;
    let mut s = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    let read =
        tokio::time::timeout(std::time::Duration::from_secs(5), s.read_exact(&mut head)).await;
    assert!(
        read.is_err() || read.unwrap().is_err() || head[1] != 0,
        "bad pin connected"
    );
    // disable_sni: no SNI but still verifies server_name via pin.
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost","disable_sni":true,
                    "certificate_sha256":["{cert_pin}"]}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"no sni").await, b"no sni");
    // fragment + record_fragment echo.
    for field in ["fragment", "record_fragment"] {
        let mixed = run_config(format!(
            r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true,"{field}":true}}}}"#
        ))
        .await;
        assert_eq!(
            socks5_echo(mixed, echo, b"fragmented").await,
            b"fragmented",
            "{field}"
        );
    }
    // Unimplemented fields listed together at dial.
    let config = format!(
        r#"{{"outbounds":[{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost","engine":"apple",
                    "spoof":"example.com","kernel_tx":true,"kernel_rx":true}}}}]}}"#
    );
    let options = option::parse(&config).unwrap();
    let tls = match &options.outbounds[0].kind {
        option::OutboundKind::Vless { tls, .. } => tls.clone().unwrap(),
        _ => panic!(),
    };
    let (a, _b) = tokio::io::duplex(64);
    let err = match tls::tls::tls_wrap(Box::pin(a), &tls, "127.0.0.1").await {
        Ok(_) => panic!("expected error"),
        Err(e) => e.to_string(),
    };
    // kernel_tx/kernel_rx and spoof are implemented
    // (kTLS / raw-socket injection) but cannot combine:
    // the error lists engine and the kernel+spoof
    // conflict, never spoof as unimplemented.
    assert!(
        err.contains("engine")
            && err.contains("kernel_tx/kernel_rx with spoof")
            && !err.contains("unimplemented"),
        "{err}"
    );
    // handshake_timeout against a silent server.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let config = format!(
        r#"{{"outbounds":[{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{silent_port},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true,
                    "handshake_timeout":"300ms"}}}}]}}"#
    );
    let options = option::parse(&config).unwrap();
    let tls = match &options.outbounds[0].kind {
        option::OutboundKind::Vless { tls, .. } => tls.clone().unwrap(),
        _ => panic!(),
    };
    let stream = TcpStream::connect(("127.0.0.1", silent_port))
        .await
        .unwrap();
    let err = match tls::tls::tls_wrap(Box::pin(stream), &tls, "127.0.0.1").await {
        Ok(_) => panic!("expected error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("handshake timeout"), "{err}");
    // Config-time validation: reality without utls, bad version/curve.
    for (json, needle) in [
        (
            r#"{"outbounds":[{"type":"vless","tag":"a","server":"x","server_port":443,"uuid":"u","tls":{"enabled":true,"reality":{"enabled":true,"public_key":"k"}}}]}"#,
            "uTLS",
        ),
        (
            r#"{"outbounds":[{"type":"vless","tag":"a","server":"x","server_port":443,"uuid":"u","tls":{"enabled":true,"min_version":"9.9"}}]}"#,
            "version",
        ),
        (
            r#"{"outbounds":[{"type":"vless","tag":"a","server":"x","server_port":443,"uuid":"u","tls":{"enabled":true,"curve_preferences":["P999"]}}]}"#,
            "curve",
        ),
    ] {
        let err = option::parse(json).unwrap_err().to_string();
        assert!(err.contains(needle), "{err} missing {needle}");
    }
}

/// Stage-5 corners that stay explicit errors (technical /
/// ecosystem reasons in README "Explicit remaining list"):
/// each must fail loudly listing the field, never silently
/// narrow or ignore.
#[tokio::test]
async fn stage5_corners_explicit_errors() {
    // Inbound kernel TLS: both fields parse and are stored
    // (honored by the transport kTLS data plane on TCP).
    let options = option::parse(
        r#"{"inbounds":[{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":0,
             "users":[{"name":"u","uuid":"123e4567-e89b-12d3-a456-426614174000"}],
             "tls":{"enabled":true,"kernel_tx":true,"kernel_rx":true}}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let inbound_tls = match &options.inbounds[0].kind {
        option::InboundKind::Vless { tls, .. } => tls.clone().unwrap(),
        other => panic!("{other:?}"),
    };
    assert!(inbound_tls.kernel_tx && inbound_tls.kernel_rx);
    // Route tls_spoof: parses and is carried (raw-socket
    // injection in transport tls_spoof.rs); spoof_method
    // alone still errors naming the requirement.
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"route-options","tls_spoof":"x.example",
                                "tls_spoof_method":"wrong-checksum"}],
                     "final":"direct"}}"#,
    )
    .unwrap();
    match &options.route.rules[0] {
        option::Rule::Default { action, .. } => match action {
            option::RuleAction::RouteOptions { options } => {
                assert_eq!(options.tls_spoof.as_deref(), Some("x.example"));
                assert_eq!(options.tls_spoof_method.as_deref(), Some("wrong-checksum"));
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
    let err = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"route-options","tls_spoof_method":"wrong-ack"}],
                     "final":"direct"}}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("spoof_method requires spoof"), "{err}");
    // Server curve_preferences: all five official values
    // build (P521 via the p521 kx group, X25519MLKEM768 via
    // aws-lc-rs); an unknown curve errors listing it instead
    // of silently narrowing. cipher_suites likewise.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut tls = common::InboundTlsOptions {
        enabled: true,
        certificate: vec![cert.cert.pem()],
        key: vec![cert.key_pair.serialize_pem()],
        curve_preferences: vec![
            "X25519".into(),
            "P521".into(),
            "X25519MLKEM768".into(),
            "P256".into(),
            "P384".into(),
        ],
        ..Default::default()
    };
    assert!(tls::tls::tls_server_config(&tls, &["h2"]).is_ok());
    tls.curve_preferences = vec!["X25519".into(), "P999".into()];
    let err = tls::tls::tls_server_config(&tls, &["h2"])
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("curve_preferences") && err.contains("P999"),
        "{err}"
    );
    tls.curve_preferences = vec!["X25519".into()];
    tls.cipher_suites = vec![
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        "TLS_RSA_WITH_RC4_128_SHA".into(),
    ];
    let err = tls::tls::tls_server_config(&tls, &["h2"])
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("cipher_suites") && err.contains("TLS_RSA_WITH_RC4_128_SHA"),
        "{err}"
    );
    // Supported-only lists build.
    tls.cipher_suites = vec!["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()];
    assert!(tls::tls::tls_server_config(&tls, &["h2"]).is_ok());
    // Server ECH over QUIC is implemented (custom quinn
    // crypto session); without ECH keys it errors naming
    // the missing keys, not as unimplemented.
    tls.ech_enabled = true;
    let err = proto::inbound::quic_server::quic_server_config(
        &tls,
        &["h3"],
        &option::QuicOptions::default(),
        "",
        false,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("ECH keys"), "{err}");
    // ECH + client authentication is implemented on the
    // hand-written flight; without ECH keys it likewise
    // errors naming the missing keys before any handshake.
    tls.client_authentication = "require-and-verify".into();
    let (a, _b) = tokio::io::duplex(64);
    let err = match tls::ech_server::tls_accept_options(Box::pin(a), &tls, &["h2"], None).await {
        Ok(_) => panic!("ech without keys must error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("ECH keys"), "{err}");
}

// ---------- v2ray transports ----------

async fn read_http_head(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await.unwrap();
        if n == 0 && buf.is_empty() {
            return (String::new(), Vec::new());
        }
        assert!(n > 0, "eof in http head");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return (
                String::from_utf8_lossy(&buf[..pos]).into_owned(),
                buf[pos + 4..].to_vec(),
            );
        }
    }
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn b64url_decode(s: &str) -> Vec<u8> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, b) in chunk.iter().enumerate() {
            vals[i] = table[*b as usize];
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    out
}

/// Frame-level ws echo server; early data (if any) is the first
/// chunk of the vless stream. Records the early-data header.
async fn ws_server(seen: Arc<tokio::sync::Mutex<Vec<String>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let (head, leftover) = read_http_head(&mut s).await;
                let early = header_value(&head, "sec-websocket-protocol")
                    .map(b64url_decode)
                    .unwrap_or_default();
                seen.lock().await.push(format!(
                    "early={} path={}",
                    early.len(),
                    head.lines().next().unwrap_or("")
                ));
                s.write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                        ws_accept(&head)
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                // Duplex bridge: frames <-> plain stream for vless.
                let (app, bridge) = tokio::io::duplex(64 * 1024);
                let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
                let (mut rd, mut wr) = tokio::io::split(s);
                if !early.is_empty() {
                    app_wr.write_all(&early).await.unwrap();
                }
                tokio::spawn(async move {
                    let mut pending = leftover;
                    let mut chunk = [0u8; 8192];
                    loop {
                        // parse one frame
                        let frame = loop {
                            if pending.len() >= 2 {
                                let masked = pending[1] & 0x80 != 0;
                                let mut len = (pending[1] & 0x7f) as usize;
                                let mut pos = 2;
                                if len == 126 && pending.len() >= 4 {
                                    len = u16::from_be_bytes([pending[2], pending[3]]) as usize;
                                    pos = 4;
                                } else if len == 127 && pending.len() >= 10 {
                                    len = u64::from_be_bytes(pending[2..10].try_into().unwrap())
                                        as usize;
                                    pos = 10;
                                }
                                let mask_len = if masked { 4 } else { 0 };
                                if pending.len() >= pos + mask_len + len && len < 1_000_000 {
                                    let mask: Vec<u8> = pending[pos..pos + mask_len].to_vec();
                                    let mut payload: Vec<u8> = pending
                                        .drain(..pos + mask_len + len)
                                        .skip(pos + mask_len)
                                        .collect();
                                    if masked {
                                        for (i, b) in payload.iter_mut().enumerate() {
                                            *b ^= mask[i % 4];
                                        }
                                    }
                                    break payload;
                                }
                            }
                            match rd.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => pending.extend_from_slice(&chunk[..n]),
                            }
                        };
                        if app_wr.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                });
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match app_rd.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut frame = vec![0x82u8];
                                if n < 126 {
                                    frame.push(n as u8);
                                } else {
                                    frame.push(126);
                                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                                }
                                frame.extend_from_slice(&buf[..n]);
                                if wr.write_all(&frame).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
                let mut app = app;
                vless_serve_echo(&mut app).await;
                echo_loop(&mut app).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn ws_early_data_echo() {
    let echo = echo_server().await;
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let server = ws_server(seen.clone()).await;
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "transport":{{"type":"ws","path":"/ws","max_early_data":2048,
                          "early_data_header_name":"Sec-WebSocket-Protocol"}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"early ws").await, b"early ws");
    let seen = seen.lock().await;
    assert!(
        seen.iter().any(|s| !s.starts_with("early=0")),
        "no early data header seen: {seen:?}"
    );
}

#[tokio::test]
async fn httpupgrade_echo() {
    let echo = echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (head, _leftover) = read_http_head(&mut s).await;
                assert!(head.starts_with("GET /upgrade"), "{head}");
                assert_eq!(header_value(&head, "upgrade"), Some("websocket"));
                s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                    .await
                    .unwrap();
                vless_serve_echo(&mut s).await;
                echo_loop(&mut s).await;
            });
        }
    });
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "transport":{{"type":"httpupgrade","host":"example.com","path":"/upgrade"}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"httpupgrade").await,
        b"httpupgrade"
    );
}

/// h2 server for grpc/http transports; records request path/method.
async fn h2_server(grpc: bool, seen: Arc<tokio::sync::Mutex<Vec<String>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut conn = match h2::server::handshake(s).await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                while let Some(result) = conn.accept().await {
                    let (request, mut respond) = match result {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    seen.lock().await.push(format!(
                        "{} {} ct={:?}",
                        request.method(),
                        request.uri().path(),
                        request
                            .headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                    ));
                    let response = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = match respond.send_response(response, false) {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    let mut recv = request.into_body();
                    let (app, bridge) = tokio::io::duplex(64 * 1024);
                    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
                    tokio::spawn(async move {
                        let mut pending: Vec<u8> = Vec::new();
                        while let Some(data) = recv.data().await {
                            let Ok(data) = data else { break };
                            let _ = recv.flow_control().release_capacity(data.len());
                            if grpc {
                                pending.extend_from_slice(&data);
                                loop {
                                    match transport::stream::grpc_unframe(&mut pending) {
                                        Ok(Some(payload)) => {
                                            if app_wr.write_all(&payload).await.is_err() {
                                                return;
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(_) => return,
                                    }
                                }
                            } else if app_wr.write_all(&data).await.is_err() {
                                return;
                            }
                        }
                        let _ = app_wr.shutdown().await;
                    });
                    tokio::spawn(async move {
                        let mut buf = [0u8; 8192];
                        loop {
                            match app_rd.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let data = if grpc {
                                        transport::stream::grpc_frame(&buf[..n])
                                    } else {
                                        bytes::Bytes::copy_from_slice(&buf[..n])
                                    };
                                    if send.send_data(data, false).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        let _ = send.send_data(bytes::Bytes::new(), true);
                    });
                    tokio::spawn(async move {
                        let mut app = app;
                        vless_serve_echo(&mut app).await;
                        echo_loop(&mut app).await;
                    });
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn grpc_and_http_transport_echo() {
    let echo = echo_server().await;
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let grpc_server = h2_server(true, seen.clone()).await;
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{grpc_server},"uuid":"{UUID}",
            "transport":{{"type":"grpc","service_name":"GunService",
                          "idle_timeout":"15s","ping_timeout":"10s",
                          "permit_without_stream":true}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"grpc echo").await, b"grpc echo");
    assert!(
        seen.lock()
            .await
            .iter()
            .any(|s| s.contains("POST /GunService/Tun")),
        "{:?}",
        seen.lock().await
    );

    // Plaintext http transport is HTTP/1.1 (official
    // v2rayhttp NewClient without TLS): request head + raw
    // vless stream, 200 response head.
    let seen_http = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let http_server = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_http = seen_http.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let seen_http = seen_http.clone();
                tokio::spawn(async move {
                    let (head, leftover) = read_http_head(&mut s).await;
                    seen_http
                        .lock()
                        .await
                        .push(head.lines().next().unwrap_or("").to_string());
                    s.write_all(b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n\r\n")
                        .await
                        .unwrap();
                    // leftover + stream is the vless request.
                    let mut stream = PrefixedStream {
                        prefix: std::collections::VecDeque::from(leftover),
                        inner: s,
                    };
                    vless_serve_echo(&mut stream).await;
                    echo_loop(&mut stream).await;
                });
            }
        });
        port
    };
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{http_server},"uuid":"{UUID}",
            "transport":{{"type":"http","host":["example.com"],"path":"/h2"}}}}"#
    ))
    .await;
    assert_eq!(socks5_echo(mixed, echo, b"http echo").await, b"http echo");
    assert!(
        seen_http.lock().await.iter().any(|s| s.contains("PUT /h2")),
        "{:?}",
        seen_http.lock().await
    );
}

// ---------- xhttp ----------

type XhttpSessions = Arc<
    tokio::sync::Mutex<
        std::collections::HashMap<
            String,
            (
                tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
                tokio::sync::mpsc::UnboundedSender<(u64, Vec<u8>)>,
            ),
        >,
    >,
>;

async fn read_chunked_body(
    s: &mut TcpStream,
    leftover: Vec<u8>,
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
) {
    let mut pending = leftover;
    let mut chunk = [0u8; 8192];
    'outer: loop {
        let size = loop {
            if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&pending[..pos]).into_owned();
                pending.drain(..pos + 2);
                match usize::from_str_radix(line.trim(), 16) {
                    Ok(size) => break size,
                    Err(_) => break 'outer,
                }
            }
            match s.read(&mut chunk).await {
                Ok(0) | Err(_) => break 'outer,
                Ok(n) => pending.extend_from_slice(&chunk[..n]),
            }
        };
        if size == 0 {
            break;
        }
        let mut remaining = size;
        while remaining > 0 {
            if pending.is_empty() {
                match s.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            }
            let take = remaining.min(pending.len());
            let data: Vec<u8> = pending.drain(..take).collect();
            if tx.send(data).is_err() {
                return;
            }
            remaining -= take;
        }
        let mut crlf = 0;
        while crlf < 2 {
            if pending.is_empty() {
                match s.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            }
            pending.drain(..1);
            crlf += 1;
        }
    }
}

async fn write_chunked(s: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    s.write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    s.write_all(data).await?;
    s.write_all(b"\r\n").await
}

/// Minimal splithttp server: stream-one (single POST), stream-up
/// (GET down + POST up), packet-up (GET down + sequenced POSTs,
/// reordered by seq). Session/seq from path suffix.
async fn xhttp_server(seen: Arc<tokio::sync::Mutex<Vec<String>>>) -> u16 {
    let sessions: XhttpSessions = Arc::new(tokio::sync::Mutex::new(Default::default()));
    xhttp_server_shared(seen, sessions).await
}

/// Same server with a caller-shared session registry, for
/// download_settings (GET and POST legs land on different
/// listeners of one logical server).
async fn xhttp_server_shared(
    seen: Arc<tokio::sync::Mutex<Vec<String>>>,
    sessions: XhttpSessions,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen.clone();
            let sessions = sessions.clone();
            tokio::spawn(async move {
                // Loop for HTTP/1.1 keep-alive reuse of
                // packet-up POST connections (xmux pool);
                // other request kinds break after handling.
                loop {
                    let (head, leftover) = read_http_head(&mut s).await;
                    if head.is_empty() {
                        break;
                    }
                    let first = head.lines().next().unwrap_or("").to_string();
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let referer = header_value(&head, "referer").unwrap_or("").to_string();
                    seen.lock().await.push(format!(
                        "{method} {path} referer_padding={}",
                        referer.matches('X').count()
                    ));
                    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
                    // /xh/<session>[/<seq>]
                    let session = segments.get(1).unwrap_or(&"").to_string();
                    let seq: Option<u64> = segments.get(2).and_then(|v| v.parse().ok());
                    let content_length: Option<usize> =
                        header_value(&head, "content-length").and_then(|v| v.parse().ok());
                    if method == "GET" {
                        // Download stream: register session, stream chunks.
                        let (down_tx, mut down_rx) =
                            tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        let (up_tx, mut up_rx) =
                            tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();
                        sessions
                            .lock()
                            .await
                            .insert(session.clone(), (down_tx, up_tx));
                        // Vless serve over duplex fed by ordered uploads.
                        let (app, bridge) = tokio::io::duplex(64 * 1024);
                        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
                        tokio::spawn(async move {
                            let mut next_seq = 0u64;
                            let mut buffered: std::collections::HashMap<u64, Vec<u8>> =
                                Default::default();
                            while let Some((seq, data)) = up_rx.recv().await {
                                if seq == u64::MAX {
                                    // stream-up marker: in-order chunk
                                    if app_wr.write_all(&data).await.is_err() {
                                        return;
                                    }
                                    continue;
                                }
                                buffered.insert(seq, data);
                                while let Some(data) = buffered.remove(&next_seq) {
                                    if app_wr.write_all(&data).await.is_err() {
                                        return;
                                    }
                                    next_seq += 1;
                                }
                            }
                        });
                        let down_tx2 = sessions.lock().await.get(&session).unwrap().0.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 8192];
                            loop {
                                match app_rd.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if down_tx2.send(buf[..n].to_vec()).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                        tokio::spawn(async move {
                            let mut app = app;
                            vless_serve_echo(&mut app).await;
                            echo_loop(&mut app).await;
                        });
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .await
                        .unwrap();
                        while let Some(data) = down_rx.recv().await {
                            if write_chunked(&mut s, &data).await.is_err() {
                                break;
                            }
                        }
                    } else if seq.is_some() {
                        // packet-up POST with content-length body.
                        let len = content_length.unwrap_or(0);
                        let mut body = leftover;
                        while body.len() < len {
                            let mut chunk = [0u8; 8192];
                            match s.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => body.extend_from_slice(&chunk[..n]),
                            }
                        }
                        body.truncate(len);
                        if let Some((_, up_tx)) = sessions.lock().await.get(&session) {
                            let _ = up_tx.send((seq.unwrap(), body));
                        }
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                        // Keep-alive: serve the next POST on this
                        // connection (xmux reuse).
                        continue;
                    } else if sessions.lock().await.contains_key(&session) {
                        // stream-up upload POST (chunked).
                        let up_tx = sessions.lock().await.get(&session).unwrap().1.clone();
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                let _ = up_tx.send((u64::MAX, data));
                            }
                        });
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                        read_chunked_body(&mut s, leftover, tx).await;
                    } else {
                        // stream-one: single POST, chunked both ways.
                        let (app, bridge) = tokio::io::duplex(64 * 1024);
                        let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                if app_wr.write_all(&data).await.is_err() {
                                    return;
                                }
                            }
                        });
                        tokio::spawn(async move {
                            let mut app = app;
                            vless_serve_echo(&mut app).await;
                            echo_loop(&mut app).await;
                        });
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .await
                        .unwrap();
                        let (mut rd, mut wr) = tokio::io::split(s);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 8192];
                            loop {
                                match app_rd.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        let mut out = format!("{:x}\r\n", n).into_bytes();
                                        out.extend_from_slice(&buf[..n]);
                                        out.extend_from_slice(b"\r\n");
                                        if wr.write_all(&out).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                        // read chunked upload from rd
                        let mut pending = leftover;
                        let mut chunk = [0u8; 8192];
                        'outer: loop {
                            let size = loop {
                                if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                                    let line =
                                        String::from_utf8_lossy(&pending[..pos]).into_owned();
                                    pending.drain(..pos + 2);
                                    match usize::from_str_radix(line.trim(), 16) {
                                        Ok(size) => break size,
                                        Err(_) => break 'outer,
                                    }
                                }
                                match rd.read(&mut chunk).await {
                                    Ok(0) | Err(_) => break 'outer,
                                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                                }
                            };
                            if size == 0 {
                                break;
                            }
                            let mut remaining = size;
                            while remaining > 0 {
                                if pending.is_empty() {
                                    match rd.read(&mut chunk).await {
                                        Ok(0) | Err(_) => break 'outer,
                                        Ok(n) => pending.extend_from_slice(&chunk[..n]),
                                    }
                                }
                                let take = remaining.min(pending.len());
                                let data: Vec<u8> = pending.drain(..take).collect();
                                if tx.send(data).is_err() {
                                    break 'outer;
                                }
                                remaining -= take;
                            }
                            let mut crlf = 0;
                            while crlf < 2 {
                                if pending.is_empty() {
                                    match rd.read(&mut chunk).await {
                                        Ok(0) | Err(_) => break 'outer,
                                        Ok(n) => pending.extend_from_slice(&chunk[..n]),
                                    }
                                }
                                pending.drain(..1);
                                crlf += 1;
                            }
                        }
                    }
                    break;
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn xhttp_modes_echo() {
    let echo = echo_server().await;
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let server = xhttp_server(seen.clone()).await;
    for mode in ["stream-one", "stream-up", "packet-up", "auto"] {
        let mixed = run_config(format!(
            r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
                "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"{mode}"}}}}"#
        ))
        .await;
        let payload = format!("xhttp {mode}");
        assert_eq!(
            socks5_echo(mixed, echo, payload.as_bytes()).await,
            payload.as_bytes(),
            "{mode}"
        );
    }
    {
        // Scope the guard: the mock server pushes into `seen`
        // per request, holding it across the xmux echo below
        // deadlocks the GET handler (the CI hang).
        let seen = seen.lock().await;
        assert!(
            seen.iter()
                .any(|s| s.contains("referer_padding=") && !s.ends_with("=0")),
            "x_padding missing: {seen:?}"
        );
    }
    // xmux packet-up: small chunks force many POSTs over the
    // pooled keep-alive connections, rotating every 2 requests
    // (h_max_request_times); quic fields parse/validate (they
    // only take effect on the h3 path).
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"packet-up",
                "uplink_chunk_size":4,"sc_min_posts_interval_ms":1,
                "xmux":{{"max_connections":2,"h_max_request_times":"2-2",
                         "h_max_reusable_secs":"1800-3000","h_keep_alive_period":45}},
                "quic_congestion":"bbr"}}}}"#
    ))
    .await;
    let payload = b"xmux pooled packet-up payload, several posts";
    assert_eq!(
        socks5_echo(mixed, echo, payload).await,
        payload,
        "xmux packet-up"
    );
    // download_settings: GET stream-down lands on the download
    // listener, POSTs stay on the upload listener (shared
    // session registry = one logical server).
    let sessions: XhttpSessions = Arc::new(tokio::sync::Mutex::new(Default::default()));
    let up_seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let down_seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let up_server = xhttp_server_shared(up_seen.clone(), sessions.clone()).await;
    let down_server = xhttp_server_shared(down_seen.clone(), sessions).await;
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{up_server},"uuid":"{UUID}",
            "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"packet-up",
                "download_settings":{{"server":"127.0.0.1","server_port":{down_server},
                    "host":["example.com"],"path":"/xh","mode":"packet-up"}}}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"download settings split").await,
        b"download settings split",
        "download_settings"
    );
    assert!(
        down_seen.lock().await.iter().any(|s| s.starts_with("GET ")),
        "download GET must hit download listener: {:?}",
        down_seen.lock().await
    );
    assert!(
        up_seen.lock().await.iter().any(|s| s.starts_with("POST ")),
        "upload POST must hit upload listener: {:?}",
        up_seen.lock().await
    );
    // Validation mirrors transport/v2rayxhttp/config.go +
    // xhttp.go: xmux mutual exclusion, quic congestion rules,
    // nested download_settings, stream-one + download_settings.
    for (transport, needle) in [
        (
            r#"{"type":"xhttp","xmux":{"max_connections":1,"max_concurrency":1}}"#,
            "cannot be specified together",
        ),
        (
            r#"{"type":"xhttp","quic_congestion":"force-brutal","quic_up":1000}"#,
            "quic_up >= 65536",
        ),
        (
            r#"{"type":"xhttp","quic_congestion":"cubic"}"#,
            "unknown quic_congestion",
        ),
        (
            r#"{"type":"xhttp","mode":"stream-one","download_settings":{"server":"y"}}"#,
            "can not use download_settings in stream-one mode",
        ),
        (
            r#"{"type":"xhttp","download_settings":{"download_settings":{"server":"y"}}}"#,
            "nested download_settings",
        ),
    ] {
        let err = option::parse(&format!(
            r#"{{"outbounds":[{{"type":"vless","tag":"a","server":"x","server_port":443,"uuid":"u",
               "transport":{transport}}}]}}"#
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

/// xhttp over HTTP/2, JSON config closed loop: our vless
/// inbound (TLS + xhttp transport) against our vless outbound
/// for every mode, plus the ALPN version-selection corners:
/// empty ALPN defaults to h2, ALPN ["http/1.1"] stays HTTP/1.1
/// over TLS, and plaintext stays HTTP/1.1. Self-consistency
/// only (both ends ours), not Xray interop.
#[allow(deprecated)]
#[tokio::test]
async fn xhttp_h2_modes_echo() {
    let echo = echo_server().await;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem().replace('\n', "\\n");
    let key_pem = cert.key_pair.serialize_pem().replace('\n', "\\n");
    // (mode, client alpn json, server alpn json)
    for (mode, client_alpn, server_alpn) in [
        ("stream-one", r#","alpn":["h2"]"#, r#","alpn":["h2"]"#),
        ("stream-up", r#","alpn":["h2"]"#, r#","alpn":["h2"]"#),
        ("packet-up", r#","alpn":["h2"]"#, r#","alpn":["h2"]"#),
        ("auto", r#","alpn":["h2"]"#, r#","alpn":["h2"]"#),
        // Empty ALPN both ends: decideHTTPVersion -> h2,
        // offering ["h2", "http/1.1"].
        ("packet-up", "", ""),
        ("stream-one", "", ""),
        // Only http/1.1: HTTP/1.1 over TLS, packet-up POSTs
        // reuse the keep-alive connection against our server.
        (
            "packet-up",
            r#","alpn":["http/1.1"]"#,
            r#","alpn":["http/1.1"]"#,
        ),
        (
            "stream-up",
            r#","alpn":["http/1.1"]"#,
            r#","alpn":["http/1.1"]"#,
        ),
    ] {
        let server_config = format!(
            r#"{{"inbounds":[{{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":0,
                "users":[{{"name":"u","uuid":"{UUID}"}}],
                "tls":{{"enabled":true,"server_name":"localhost"{server_alpn},
                        "certificate":["{cert_pem}"],"key":["{key_pem}"]}},
                "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"{mode}"}}}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"final":"direct"}}}}"#
        );
        let server_engine = Engine::new(option::parse(&server_config).unwrap());
        let server = server_engine.start_inbounds().await.unwrap()["in"].port();
        let mixed = run_config(format!(
            r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true{client_alpn}}},
                "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"{mode}",
                    "uplink_chunk_size":8192,"sc_min_posts_interval_ms":1}}}}"#
        ))
        .await;
        // >64KiB payload: multiple DATA frames / flow-control
        // windows both ways, several packet-up POSTs.
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            socks5_echo(mixed, echo, &payload).await,
            payload,
            "xhttp {mode} client_alpn={client_alpn} server_alpn={server_alpn}"
        );
        drop(server_engine);
    }
    // Plaintext (no TLS) stays HTTP/1.1 against our own
    // inbound, packet-up keep-alive reuse included.
    let server_config = format!(
        r#"{{"inbounds":[{{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":0,
            "users":[{{"name":"u","uuid":"{UUID}"}}],
            "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"packet-up"}}}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"final":"direct"}}}}"#
    );
    let server_engine = Engine::new(option::parse(&server_config).unwrap());
    let server = server_engine.start_inbounds().await.unwrap()["in"].port();
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"packet-up",
                "uplink_chunk_size":4096,"sc_min_posts_interval_ms":1}}}}"#
    ))
    .await;
    let payload: Vec<u8> = (0..50_000u32).map(|i| (i % 241) as u8).collect();
    assert_eq!(
        socks5_echo(mixed, echo, &payload).await,
        payload,
        "xhttp plaintext packet-up"
    );
    drop(server_engine);
}

/// xhttp over HTTP/3, JSON config closed loop: our vless
/// inbound (TLS ALPN ["h3"] -> UDP-only h3 server) against
/// our vless outbound (ALPN ["h3"] -> QUIC dial) for every
/// mode, plus force-brutal congestion. Self-consistency only
/// (both ends ours), not Xray interop. Real UDP: CI-gated
/// like other UDP tests.
#[allow(deprecated)]
#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn xhttp_h3_modes_echo() {
    assert_eq!(std::env::var("SINGBOX_RUST_UDP_TESTS").unwrap(), "1");
    let echo = echo_server().await;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem().replace('\n', "\\n");
    let key_pem = cert.key_pair.serialize_pem().replace('\n', "\\n");
    for (mode, extra) in [
        ("stream-one", ""),
        ("stream-up", ""),
        ("packet-up", ""),
        ("auto", ""),
        (
            "packet-up",
            r#","quic_congestion":"force-brutal","quic_up":1048576"#,
        ),
        ("stream-up", r#","quic_congestion":"reno""#),
    ] {
        let server_config = format!(
            r#"{{"inbounds":[{{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":0,
                "users":[{{"name":"u","uuid":"{UUID}"}}],
                "tls":{{"enabled":true,"server_name":"localhost","alpn":["h3"],
                        "certificate":["{cert_pem}"],"key":["{key_pem}"]}},
                "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"{mode}"}}}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"final":"direct"}}}}"#
        );
        let server_engine = Engine::new(option::parse(&server_config).unwrap());
        let server = server_engine.start_inbounds().await.unwrap()["in"].port();
        let mixed = run_config(format!(
            r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
                "tls":{{"enabled":true,"server_name":"localhost","insecure":true,"alpn":["h3"]}},
                "transport":{{"type":"xhttp","host":["example.com"],"path":"/xh","mode":"{mode}",
                    "uplink_chunk_size":8192,"sc_min_posts_interval_ms":1{extra}}}}}"#
        ))
        .await;
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            socks5_echo(mixed, echo, &payload).await,
            payload,
            "xhttp h3 {mode} extra={extra}"
        );
        drop(server_engine);
    }
}

/// QUIC transport needs real UDP: CI-gated like other UDP tests.
#[allow(deprecated)]
#[tokio::test]
#[ignore]
async fn quic_transport_real_udp() {
    assert_eq!(std::env::var("SINGBOX_RUST_UDP_TESTS").unwrap(), "1");
    let echo = echo_server().await;
    // QUIC server with ALPN h3, one bidi stream per connection.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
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
    let server_port = endpoint.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let (app, bridge) = tokio::io::duplex(64 * 1024);
                            let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
                            tokio::spawn(async move {
                                let mut buf = [0u8; 8192];
                                loop {
                                    match recv.read(&mut buf).await {
                                        Ok(Some(n)) => {
                                            if app_wr.write_all(&buf[..n]).await.is_err() {
                                                return;
                                            }
                                        }
                                        _ => return,
                                    }
                                }
                            });
                            tokio::spawn(async move {
                                let mut buf = [0u8; 8192];
                                loop {
                                    match app_rd.read(&mut buf).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if send.write_all(&buf[..n]).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });
                            let mut app = app;
                            vless_serve_echo(&mut app).await;
                            echo_loop(&mut app).await;
                        });
                    }
                }
            });
        }
    });
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server_port},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true}},
            "transport":{{"type":"quic"}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"quic transport").await,
        b"quic transport"
    );
}

// ---------- multiplex ----------

#[tokio::test]
async fn multiplex_protocols_echo_and_pooling() {
    let echo = echo_server().await;
    for (protocol, padding) in [
        ("smux", false),
        ("smux", true),
        ("yamux", false),
        ("yamux", true),
        ("h2mux", false),
        ("", false),
    ] {
        // Real inbound multiplex server (the fake padding
        // terminator was frame-count sensitive to TCP
        // coalescing under parallel CI load).
        let server_config = format!(
            r#"{{"inbounds":[{{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":0,
                "users":[{{"name":"u","uuid":"{UUID}"}}],
                "multiplex":{{"enabled":true,"padding":{padding}}}}}] ,
                "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"final":"direct"}}}}"#
        );
        let server_engine = Engine::new(option::parse(&server_config).unwrap());
        let server = server_engine.start_inbounds().await.unwrap()["in"].port();
        let mixed = run_config(format!(
            r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
                "multiplex":{{"enabled":true,"protocol":"{protocol}","padding":{padding},
                              "max_connections":1,"min_streams":1,"max_streams":4}}}}"#
        ))
        .await;
        // Two sequential + two concurrent streams over one session.
        assert_eq!(
            socks5_echo(mixed, echo, b"mux one").await,
            b"mux one",
            "{protocol} padding={padding}"
        );
        let (a, b) = tokio::join!(
            socks5_echo(mixed, echo, b"mux two"),
            socks5_echo(mixed, echo, b"mux three")
        );
        assert_eq!(a, b"mux two");
        assert_eq!(b, b"mux three");
        drop(server_engine);
    }
    // brutal: the speed-exchange stream runs against a real
    // inbound whose multiplex has brutal disabled, so the
    // server returns the official remote error and the dial
    // fails (sing-mux brutal.go). The setsockopt success
    // path needs the tcp-brutal kernel module.
    let server_config = format!(
        r#"{{"inbounds":[{{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":0,
            "users":[{{"name":"u","uuid":"{UUID}"}}],
            "multiplex":{{"enabled":true}}}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"final":"direct"}}}}"#
    );
    let server_engine = Engine::new(option::parse(&server_config).unwrap());
    let server = server_engine.start_inbounds().await.unwrap()["in"].port();
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "multiplex":{{"enabled":true,"protocol":"smux",
                          "brutal":{{"enabled":true,"up_mbps":10,"down_mbps":10}}}}}}"#
    ))
    .await;
    let mut s = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    let read =
        tokio::time::timeout(std::time::Duration::from_secs(5), s.read_exact(&mut head)).await;
    assert!(
        read.is_err() || read.unwrap().is_err() || head[1] != 0,
        "brutal connected"
    );
    drop(server_engine);
}

// ---------- vision ----------

#[tokio::test]
async fn vision_padding_echo() {
    let echo = echo_server().await;
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    let seen_task = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen_task.clone();
            tokio::spawn(async move {
                let flow = vless_serve_echo(&mut s).await;
                seen.lock().await.push(format!("flow={flow:?}"));
                // Unpad: first block UUID, then blocks until end.
                let mut uuid = [0u8; 16];
                s.read_exact(&mut uuid).await.unwrap();
                seen.lock().await.push(format!("uuid={:02x?}", &uuid[..4]));
                let mut within_padding = true;
                let mut first_block = true;
                loop {
                    if within_padding {
                        let mut head = [0u8; 5];
                        if s.read_exact(&mut head).await.is_err() {
                            break;
                        }
                        let command = head[0];
                        let content_len = u16::from_be_bytes([head[1], head[2]]) as usize;
                        let padding_len = u16::from_be_bytes([head[3], head[4]]) as usize;
                        let mut content = vec![0u8; content_len];
                        s.read_exact(&mut content).await.unwrap();
                        let mut pad = vec![0u8; padding_len];
                        s.read_exact(&mut pad).await.unwrap();
                        seen.lock().await.push(format!(
                            "block cmd={command} content={content_len} pad={padding_len}"
                        ));
                        // Echo back with padding (first block
                        // UUID-prefixed like the client side).
                        let mut out = Vec::new();
                        if first_block {
                            out.extend_from_slice(&uuid);
                            first_block = false;
                        }
                        // Vision commands: 0 continue, 1 padding-end,
                        // 2 padding-direct. Echo with continue: the
                        // client pads every block (never sends end), so
                        // the mock must keep padding too.
                        out.push(0u8); // continue
                        out.extend_from_slice(&(content_len as u16).to_be_bytes());
                        out.extend_from_slice(&10u16.to_be_bytes());
                        out.extend_from_slice(&content);
                        out.resize(out.len() + 10, 0);
                        if s.write_all(&out).await.is_err() {
                            break;
                        }
                        if command == 1 {
                            within_padding = false;
                        }
                    } else {
                        echo_loop(&mut s).await;
                        break;
                    }
                }
            });
        }
    });
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "flow":"xtls-rprx-vision"}}"#
    ))
    .await;
    // Inner-TLS-shaped first payload (ClientHello record), then
    // application-data record triggers padding-end on write side.
    let mut payload = vec![22, 3, 1, 0, 4, 1, 0, 0, 0];
    payload.extend_from_slice(b"vision-hello");
    assert_eq!(socks5_echo(mixed, echo, &payload).await, payload);
    let seen = seen.lock().await;
    assert!(
        seen.iter().any(|s| s.contains("xtls-rprx-vision")),
        "{seen:?}"
    );
    assert!(seen.iter().any(|s| s.starts_with("block")), "{seen:?}");
}

// ---------- vless encryption (SBR extension) ----------

struct TestAead {
    key: [u8; 32],
    nonce: [u8; 12],
}
impl TestAead {
    fn new(ctx: &[u8], key: &[u8]) -> Self {
        let ctx_str = unsafe { std::str::from_utf8_unchecked(ctx) };
        Self {
            key: blake3::derive_key(ctx_str, key),
            nonce: [0u8; 12],
        }
    }
    fn next_nonce(&mut self) -> [u8; 12] {
        for i in 0..12 {
            self.nonce[11 - i] = self.nonce[11 - i].wrapping_add(1);
            if self.nonce[11 - i] != 0 {
                break;
            }
        }
        self.nonce
    }
    fn seal(&mut self, plain: &[u8], aad: &[u8]) -> Vec<u8> {
        self.seal_nonce(None, plain, aad)
    }
    fn seal_nonce(&mut self, nonce: Option<[u8; 12]>, plain: &[u8], aad: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let nonce = nonce.unwrap_or_else(|| self.next_nonce());
        aes_gcm::Aes256Gcm::new_from_slice(&self.key)
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(&nonce),
                Payload { msg: plain, aad },
            )
            .unwrap()
    }
    fn open(&mut self, cipher: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let nonce = self.next_nonce();
        aes_gcm::Aes256Gcm::new_from_slice(&self.key)
            .unwrap()
            .decrypt(
                aes_gcm::Nonce::from_slice(&nonce),
                Payload { msg: cipher, aad },
            )
            .ok()
    }
}

struct TestCtr {
    cipher: aes::Aes256,
    counter: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}
impl TestCtr {
    fn new(key: &[u8], iv: &[u8]) -> Self {
        use aes::cipher::KeyInit;
        let derived = blake3::derive_key("VLESS", key);
        let mut counter = [0u8; 16];
        counter.copy_from_slice(&iv[..16]);
        Self {
            cipher: aes::Aes256::new_from_slice(&derived).unwrap(),
            counter,
            keystream: [0u8; 16],
            pos: 16,
        }
    }
    fn xor(&mut self, data: &mut [u8]) {
        use aes::cipher::BlockEncrypt;
        for byte in data.iter_mut() {
            if self.pos == 16 {
                let mut block = aes::Block::clone_from_slice(&self.counter);
                self.cipher.encrypt_block(&mut block);
                self.keystream.copy_from_slice(&block);
                for i in (0..16).rev() {
                    self.counter[i] = self.counter[i].wrapping_add(1);
                    if self.counter[i] != 0 {
                        break;
                    }
                }
                self.pos = 0;
            }
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

type EncSessions = Arc<tokio::sync::Mutex<std::collections::HashMap<Vec<u8>, Vec<u8>>>>;

/// Server side of SBR protocol/vless/encryption/server.go with a
/// single X25519 or ML-KEM-768 NFS key. Returns (port, client key
/// base64url).
async fn encryption_server(xor_mode: u32, use_mlkem: bool, allow_0rtt: bool) -> (u16, String) {
    let x_secret = x25519_dalek::StaticSecret::from([11u8; 32]);
    let x_public = x25519_dalek::PublicKey::from(&x_secret);
    let mlkem_dk = ml_kem::DecapsulationKey768::from_seed(ml_kem::Seed::from([5u8; 64]));
    use ml_kem::KeyExport;
    let mlkem_ek = mlkem_dk.encapsulation_key().to_bytes().to_vec();
    let client_key = if use_mlkem {
        b64url(&mlkem_ek)
    } else {
        b64url(x_public.as_bytes())
    };
    let sessions: EncSessions = Arc::new(tokio::sync::Mutex::new(Default::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let x_secret = x_secret.clone();
            let mlkem_dk = mlkem_dk.clone();
            let mlkem_ek = mlkem_ek.clone();
            let x_public = x_public;
            let sessions = sessions.clone();
            tokio::spawn(async move {
                let _ = encryption_handle(
                    s, xor_mode, use_mlkem, allow_0rtt, &x_secret, &x_public, &mlkem_dk, &mlkem_ek,
                    &sessions,
                )
                .await;
            });
        }
    });
    (port, client_key)
}

#[allow(clippy::too_many_arguments)]
async fn encryption_handle(
    mut s: TcpStream,
    xor_mode: u32,
    use_mlkem: bool,
    allow_0rtt: bool,
    x_secret: &x25519_dalek::StaticSecret,
    x_public: &x25519_dalek::PublicKey,
    mlkem_dk: &ml_kem::DecapsulationKey768,
    mlkem_ek: &[u8],
    sessions: &EncSessions,
) -> Option<()> {
    let relay_len = if use_mlkem { 1088 } else { 32 };
    let mut iv_and_relay = vec![0u8; 16 + relay_len];
    s.read_exact(&mut iv_and_relay).await.ok()?;
    let iv = iv_and_relay[..16].to_vec();
    let mut relay = iv_and_relay[16..].to_vec();
    if xor_mode > 0 {
        let public_bytes: &[u8] = if use_mlkem {
            mlkem_ek
        } else {
            x_public.as_bytes()
        };
        TestCtr::new(public_bytes, &iv).xor(&mut relay);
    }
    let nfs_key: Vec<u8> = if use_mlkem {
        use ml_kem::Decapsulate;
        let ct = ml_kem::ml_kem_768::Ciphertext::try_from(relay.as_slice()).unwrap();
        mlkem_dk.decapsulate(&ct).to_vec()
    } else {
        let mut peer = [0u8; 32];
        peer.copy_from_slice(&relay);
        x_secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(peer))
            .as_bytes()
            .to_vec()
    };
    let mut nfs_aead = TestAead::new(&iv, &nfs_key);
    let mut encrypted_length = vec![0u8; 18];
    s.read_exact(&mut encrypted_length).await.ok()?;
    let length_plain = nfs_aead.open(&encrypted_length, &[])?;
    let length = ((length_plain[0] as usize) << 8) | length_plain[1] as usize;

    let (united_key, mut server_aead, mut client_aead, mut out_ctr, mut in_ctr, pre_write);
    if length == 32 {
        // 0-RTT
        if !allow_0rtt {
            return None;
        }
        let mut encrypted_ticket = vec![0u8; 32];
        s.read_exact(&mut encrypted_ticket).await.ok()?;
        let ticket = nfs_aead.open(&encrypted_ticket, &[])?;
        let pfs_key = sessions.lock().await.get(&ticket)?.clone();
        let mut united = pfs_key;
        united.extend_from_slice(&nfs_key);
        let server_random = [21u8; 16];
        server_aead = TestAead::new(&server_random, &united);
        client_aead = TestAead::new(&encrypted_ticket, &united);
        out_ctr = (xor_mode == 2).then(|| TestCtr::new(&united, &server_random));
        in_ctr = (xor_mode == 2).then(|| TestCtr::new(&united, &iv));
        pre_write = Some(server_random.to_vec());
        united_key = united;
    } else {
        // 1-RTT
        let mut encrypted_pfs = vec![0u8; length];
        s.read_exact(&mut encrypted_pfs).await.ok()?;
        let pfs_public = nfs_aead.open(&encrypted_pfs, &[])?;
        let client_ek = ml_kem::EncapsulationKey768::new(
            &ml_kem::array::Array::try_from(&pfs_public[..1184]).unwrap(),
        )
        .ok()?;
        let m = ml_kem::B32::from([9u8; 32]);
        let (ct, mlkem_key) = client_ek.encapsulate_deterministic(&m);
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&pfs_public[1184..1184 + 32]);
        let server_x = x25519_dalek::StaticSecret::from([13u8; 32]);
        let server_x_public = x25519_dalek::PublicKey::from(&server_x);
        let x_key = server_x.diffie_hellman(&x25519_dalek::PublicKey::from(peer_x));
        let mut pfs_key = mlkem_key.to_vec();
        pfs_key.extend_from_slice(x_key.as_bytes());
        let mut server_pfs_public = ct.to_vec();
        server_pfs_public.extend_from_slice(server_x_public.as_bytes());
        let mut united = pfs_key.clone();
        united.extend_from_slice(&nfs_key);
        server_aead = TestAead::new(&server_pfs_public, &united);
        client_aead = TestAead::new(&pfs_public[..1184 + 32], &united);
        // ticket: seconds(2) + random
        let mut ticket = vec![0u8; 16];
        let seconds: u16 = if allow_0rtt { 600 } else { 0 };
        ticket[..2].copy_from_slice(&seconds.to_be_bytes());
        ticket[2..].copy_from_slice(&[17u8; 14]);
        if allow_0rtt {
            sessions.lock().await.insert(ticket.clone(), pfs_key);
        }
        let padding_length = 200usize;
        let mut server_hello = Vec::new();
        server_hello.extend_from_slice(&nfs_aead.seal_nonce(
            Some([0xff; 12]),
            &server_pfs_public,
            &[],
        ));
        server_hello.extend_from_slice(&server_aead.seal(&ticket, &[]));
        let sealed_len = server_aead.seal(&(((padding_length - 18) as u16).to_be_bytes()), &[]);
        server_hello.extend_from_slice(&sealed_len);
        let sealed_pad = server_aead.seal(&vec![0u8; padding_length - 18 - 16], &[]);
        server_hello.extend_from_slice(&sealed_pad);
        s.write_all(&server_hello).await.ok()?;
        // Client padding.
        let mut enc_len = vec![0u8; 18];
        s.read_exact(&mut enc_len).await.ok()?;
        let pad_plain = nfs_aead.open(&enc_len, &[])?;
        let pad_len = ((pad_plain[0] as usize) << 8) | pad_plain[1] as usize;
        let mut enc_pad = vec![0u8; pad_len];
        s.read_exact(&mut enc_pad).await.ok()?;
        nfs_aead.open(&enc_pad, &[])?;
        out_ctr = (xor_mode == 2).then(|| TestCtr::new(&united, &ticket));
        in_ctr = (xor_mode == 2).then(|| TestCtr::new(&united, &iv));
        pre_write = None;
        united_key = united;
    }
    let _ = united_key;
    // Record layer + vless echo.
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let (mut rd, mut wr) = tokio::io::split(s);
    tokio::spawn(async move {
        if let Some(pre) = pre_write {
            if wr.write_all(&pre).await.is_err() {
                return;
            }
        }
        let mut buf = [0u8; 8192];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut header = [23u8, 3, 3, ((n + 16) >> 8) as u8, (n + 16) as u8];
                    let sealed = server_aead.seal(&buf[..n], &header);
                    if let Some(ctr) = out_ctr.as_mut() {
                        ctr.xor(&mut header);
                    }
                    let mut out = header.to_vec();
                    out.extend_from_slice(&sealed);
                    if wr.write_all(&out).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        loop {
            let mut header = [0u8; 5];
            if rd.read_exact(&mut header).await.is_err() {
                break;
            }
            if let Some(ctr) = in_ctr.as_mut() {
                ctr.xor(&mut header);
            }
            let len = ((header[3] as usize) << 8) | header[4] as usize;
            if header[0] != 23 || !(17..=16640).contains(&len) {
                break;
            }
            let mut data = vec![0u8; len];
            if rd.read_exact(&mut data).await.is_err() {
                break;
            }
            let Some(plain) = client_aead.open(&data, &header) else {
                break;
            };
            if app_wr.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    let mut app = app;
    vless_serve_echo(&mut app).await;
    echo_loop(&mut app).await;
    Some(())
}

#[tokio::test]
async fn vless_encryption_modes_echo() {
    let echo = echo_server().await;
    for (mode, xor_mode, use_mlkem, rtt) in [
        ("native", 0, false, "1rtt"),
        ("xorpub", 1, false, "1rtt"),
        ("random", 2, false, "1rtt"),
        ("native", 0, true, "1rtt"),
        ("xorpub", 1, true, "0rtt"),
        ("random", 2, false, "0rtt"),
    ] {
        let (server, client_key) = encryption_server(xor_mode, use_mlkem, rtt == "0rtt").await;
        let encryption = format!("mlkem768x25519plus.{mode}.{rtt}.{client_key}");
        let mixed = run_config(format!(
            r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
                "encryption":"{encryption}"}}"#
        ))
        .await;
        // Twice: second connection exercises the 0-RTT ticket path.
        for payload in [b"enc one".as_slice(), b"enc two".as_slice()] {
            assert_eq!(
                socks5_echo(mixed, echo, payload).await,
                payload,
                "{mode} mlkem={use_mlkem} {rtt}"
            );
        }
    }
    // Invalid encryption strings error at dial with official wording.
    let err =
        proto::outbound::encryption::VlessEncryption::parse("mlkem768x25519plus.bogus.1rtt.AAAA")
            .err()
            .unwrap()
            .to_string();
    assert!(err.contains("invalid VLESS encryption"), "{err}");
}

#[tokio::test]
async fn vless_decryption_inbound_echo() {
    let echo = echo_server().await;
    let udp_echo = udp_echo_server().await;
    let secret = x25519_dalek::StaticSecret::from([7u8; 32]);
    let private = b64url(&[7u8; 32]);
    let public = b64url(x25519_dalek::PublicKey::from(&secret).as_bytes());
    for mode in ["native", "xorpub", "random"] {
        let server_config = format!(
            r#"{{"inbounds":[{{"type":"vless","tag":"vin","listen":"127.0.0.1","listen_port":0,
                "users":[{{"uuid":"{UUID}"}}],
                "decryption":"mlkem768x25519plus.{mode}.600s.{private}"}}],
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        );
        let server_engine = Engine::new(option::parse(&server_config).unwrap());
        let addrs = server_engine.start_inbounds().await.unwrap();
        let server_port = addrs["vin"].port();
        let mixed = run_config(format!(
            r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server_port},"uuid":"{UUID}",
                "encryption":"mlkem768x25519plus.{mode}.0rtt.{public}"}}"#
        ))
        .await;
        // Second connection resumes with the 0-RTT ticket.
        for payload in [b"dec one".as_slice(), b"dec two".as_slice()] {
            assert_eq!(socks5_echo(mixed, echo, payload).await, payload, "{mode}");
        }
        // UDP rides XUDP: the client (like Xray with cone NAT
        // on, its default) sends CommandMux with no address in
        // the VLESS header and per-packet destinations in XUDP
        // frames, inside the decryption record layer.
        for payload in [b"dec udp one".as_slice(), b"dec udp two".as_slice()] {
            assert_eq!(
                socks5_udp_echo(mixed, udp_echo, payload).await,
                payload,
                "{mode} udp"
            );
        }
        drop(server_engine);
    }
    // Vision flow: UDP still arrives as CommandMux/XUDP,
    // with vision padding wrapping the frames after the
    // response header, inside the decryption record layer.
    let server_config = format!(
        r#"{{"inbounds":[{{"type":"vless","tag":"vin","listen":"127.0.0.1","listen_port":0,
            "users":[{{"uuid":"{UUID}","flow":"xtls-rprx-vision"}}],
            "decryption":"mlkem768x25519plus.native.600s.{private}"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    );
    let server_engine = Engine::new(option::parse(&server_config).unwrap());
    let addrs = server_engine.start_inbounds().await.unwrap();
    let server_port = addrs["vin"].port();
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server_port},"uuid":"{UUID}",
            "flow":"xtls-rprx-vision",
            "encryption":"mlkem768x25519plus.native.0rtt.{public}"}}"#
    ))
    .await;
    assert_eq!(
        socks5_udp_echo(mixed, udp_echo, b"vision dec udp").await,
        b"vision dec udp"
    );
    drop(server_engine);
    // Invalid decryption fails when the inbound starts.
    let bad_config = format!(
        r#"{{"inbounds":[{{"type":"vless","tag":"vin","listen":"127.0.0.1","listen_port":0,
            "users":[{{"uuid":"{UUID}"}}],
            "decryption":"mlkem768x25519plus.native.0rtt.{private}"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    );
    let engine = Engine::new(option::parse(&bad_config).unwrap());
    let err = engine.start_inbounds().await.unwrap_err().to_string();
    assert!(err.contains("invalid VLESS decryption"), "{err}");
}

/// Xray-shaped XUDP over CommandMux (cone NAT is Xray's
/// default: UDP becomes Mux to v1.mux.cool, the VLESS header
/// carries no address, the first XUDP frame is status New
/// with an 8-byte GlobalID after the destination). The
/// inbound must answer the response header and echo packets
/// as status Keep frames; a general Mux.Cool sub-connection
/// (non-zero ID) is an explicit error, not a silent hang.
#[tokio::test]
async fn vless_mux_xudp_inbound_echo() {
    let udp_echo = udp_echo_server().await;
    let server_config = format!(
        r#"{{"inbounds":[{{"type":"vless","tag":"vin","listen":"127.0.0.1","listen_port":0,
            "users":[{{"uuid":"{UUID}"}}]}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    );
    let server_engine = Engine::new(option::parse(&server_config).unwrap());
    let addrs = server_engine.start_inbounds().await.unwrap();
    let server_port = addrs["vin"].port();
    // UUID 11111111-2222-3333-4444-555555555555 as raw bytes.
    let uuid: [u8; 16] = [
        0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55,
    ];
    fn xudp_frame(status: u8, dst_port: Option<u16>, payload: &[u8]) -> Vec<u8> {
        let mut meta = vec![0, 0, status, 1];
        if let Some(port) = dst_port {
            meta.push(2); // network: UDP
            meta.extend_from_slice(&port.to_be_bytes());
            meta.extend_from_slice(&[1, 127, 0, 0, 1]);
            if status == 1 {
                meta.extend_from_slice(&[9; 8]); // GlobalID
            }
        }
        let mut frame = (meta.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&meta);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }
    async fn read_reply(s: &mut TcpStream, expect_port: u16) -> Vec<u8> {
        let mut len = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(15), s.read_exact(&mut len))
            .await
            .expect("xudp reply timeout")
            .unwrap();
        let meta_len = u16::from_be_bytes(len) as usize;
        let mut meta = vec![0u8; meta_len];
        s.read_exact(&mut meta).await.unwrap();
        // id 0, status Keep, option data, network UDP,
        // addrport (port + family + ipv4) of the reply source.
        assert_eq!(&meta[..5], &[0, 0, 2, 1, 2], "xudp reply meta {meta:?}");
        assert_eq!(u16::from_be_bytes([meta[5], meta[6]]), expect_port);
        assert_eq!(&meta[7..12], &[1, 127, 0, 0, 1]);
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.unwrap();
        let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut payload).await.unwrap();
        payload
    }

    let mut s = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    // Header + first packet coalesced, as Xray's buffered
    // writer flushes them together.
    let mut first = vec![0];
    first.extend_from_slice(&uuid);
    first.extend_from_slice(&[0, 3]); // addons len 0, CommandMux
    first.extend_from_slice(&xudp_frame(1, Some(udp_echo), b"xudp new"));
    s.write_all(&first).await.unwrap();
    let mut response = [0u8; 2];
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        s.read_exact(&mut response),
    )
    .await
    .expect("vless mux response header timeout")
    .unwrap();
    assert_eq!(response, [0, 0]);
    assert_eq!(read_reply(&mut s, udp_echo).await, b"xudp new");
    // Keep frame carrying the destination again.
    s.write_all(&xudp_frame(2, Some(udp_echo), b"xudp keep"))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut s, udp_echo).await, b"xudp keep");
    // Keep frame without a destination reuses the last one.
    s.write_all(&xudp_frame(2, None, b"xudp keep bare"))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut s, udp_echo).await, b"xudp keep bare");
    // End frame closes the session.
    s.write_all(&[0, 4, 0, 0, 3, 0]).await.unwrap();
    let mut byte = [0u8; 1];
    let n = tokio::time::timeout(std::time::Duration::from_secs(15), s.read(&mut byte))
        .await
        .expect("xudp end close timeout")
        .unwrap();
    assert_eq!(n, 0, "server should close after XUDP End");

    // General Mux.Cool sub-connection (ID 1, TCP): explicit
    // rejection (connection closed, no reply), never a hang.
    let mut s = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    let mut bad = vec![0];
    bad.extend_from_slice(&uuid);
    bad.extend_from_slice(&[0, 3]);
    let mut meta = vec![0, 1, 1, 1, 1]; // id 1, New, data, TCP
    meta.extend_from_slice(&udp_echo.to_be_bytes());
    meta.extend_from_slice(&[1, 127, 0, 0, 1]);
    bad.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    bad.extend_from_slice(&meta);
    bad.extend_from_slice(&2u16.to_be_bytes());
    bad.extend_from_slice(b"hi");
    s.write_all(&bad).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(15), s.read(&mut buf))
        .await
        .expect("mux tcp rejection timeout")
        .unwrap();
    // At most the 2-byte response header, then EOF.
    assert!(n <= 2, "unexpected mux tcp reply {buf:?}");
    if n > 0 {
        let n = tokio::time::timeout(std::time::Duration::from_secs(15), s.read(&mut buf))
            .await
            .expect("mux tcp rejection eof timeout")
            .unwrap();
        assert_eq!(n, 0, "server should close general mux session");
    }
    drop(server_engine);
}

// ---------- provider links + client certificate ----------

#[tokio::test]
async fn provider_reality_and_grpc_links() {
    let echo = echo_server().await;
    let server = reality_server([0x01, 0x23, 0xab, 0xcd, 0, 0, 0, 0]).await;
    let link = format!(
        "vless://{UUID}@127.0.0.1:{}?security=reality&sni=example.com&fp=chrome&pbk={}&sid=0123abcd&type=tcp#reality-node",
        server.port, server.public_key_b64
    );
    let outbounds = option::provider::parse_subscription(&link).unwrap();
    assert_eq!(outbounds.len(), 1);
    match &outbounds[0].kind {
        option::OutboundKind::Vless { tls, .. } => {
            let tls = tls.as_ref().unwrap();
            assert!(tls.reality.as_ref().is_some_and(|r| r.enabled));
            assert!(tls.utls.as_ref().is_some_and(|u| u.enabled));
        }
        other => panic!("unexpected kind {other:?}"),
    }
    // Dial through the parsed outbound via a local provider file.
    let dir = std::env::temp_dir().join(format!("sb-reality-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("sub.txt");
    std::fs::write(&file, &link).unwrap();
    let config = format!(
        r#"{{"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{{"type":"selector","tag":"proxy","outbounds":["p/reality-node"]}},
                         {{"type":"direct","tag":"direct"}}],
            "providers":[{{"type":"local","tag":"p","path":{path_json}}}],
            "route":{{"final":"proxy"}}}}"#,
        path_json = serde_json::to_string(&file.to_string_lossy()).unwrap()
    );
    let options = option::parse(&config).unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    assert_eq!(
        socks5_echo(addrs["in"].port(), echo, b"link reality").await,
        b"link reality"
    );
    // grpc / xhttp link types parse to transports.
    for (link, needle) in [
        (
            format!("vless://{UUID}@example.com:443?security=tls&type=grpc&serviceName=GunService#g"),
            "grpc",
        ),
        (
            format!("vless://{UUID}@example.com:443?security=tls&type=xhttp&path=%2Fxh&mode=packet-up#x"),
            "xhttp",
        ),
        (
            format!("vless://{UUID}@example.com:443?security=tls&type=ws&path=%2Fws&ed=2048#w"),
            "ws",
        ),
    ] {
        let outbounds = option::provider::parse_subscription(&link).unwrap();
        match &outbounds[0].kind {
            option::OutboundKind::Vless { transport, .. } => {
                let debug = format!("{transport:?}").to_ascii_lowercase();
                assert!(debug.contains(needle), "{debug} missing {needle}");
            }
            other => panic!("unexpected kind {other:?}"),
        }
    }
}

#[allow(deprecated)]
#[tokio::test]
async fn tls_client_certificate() {
    let echo = echo_server().await;
    // Server requiring a client cert signed by our CA (= self-signed
    // client cert used as root).
    let client_cert = rcgen::generate_simple_self_signed(vec!["client".into()]).unwrap();
    let client_cert_pem = client_cert.cert.pem();
    let client_key_pem = client_cert.key_pair.serialize_pem();
    let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server_key =
        rustls::pki_types::PrivateKeyDer::try_from(server_cert.key_pair.serialize_der()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(client_cert.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server_cert.cert.der().clone()], server_key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(s).await {
                    vless_serve_echo(&mut tls).await;
                    echo_loop(&mut tls).await;
                }
            });
        }
    });
    let cert_json = serde_json::to_string(&vec![client_cert_pem]).unwrap();
    let key_json = serde_json::to_string(&vec![client_key_pem]).unwrap();
    let mixed = run_config(format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{server},"uuid":"{UUID}",
            "tls":{{"enabled":true,"server_name":"localhost","insecure":true,
                    "client_certificate":{cert_json},"client_key":{key_json}}}}}"#
    ))
    .await;
    assert_eq!(
        socks5_echo(mixed, echo, b"client cert").await,
        b"client cert"
    );
}
