//! Shadowsocks / VLESS / Trojan outbounds, outbound TLS, ws transport.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - `protocol/shadowsocks/outbound.go`, `protocol/vless/outbound.go`,
//!   `protocol/trojan/outbound.go`: construction, packet_encoding and flow
//!   validation, transport/tls layering order (dialer -> tls -> transport
//!   -> protocol header).
//! - Trojan wire format: `transport/trojan/protocol.go`
//!   (hex(sha224(password)) CRLF command socksaddr CRLF).
//! - VLESS wire format: sagernet/sing-vmess `vless/protocol.go`
//!   (version 0, uuid, addons protobuf flow, command, addrport) and
//!   `vless/client.go` (non-UUID string -> UUIDv5 nil namespace).
//! - Shadowsocks AEAD: sagernet/sing-shadowsocks `shadowaead`
//!   (EVP_BytesToKey master key, HKDF-SHA1 "ss-subkey", salt, chunked
//!   AEAD length+payload, little-endian nonce counter).
//! - TLS client options: `common/tls` (server_name defaults to server).
//! - ws transport: `transport/v2raywebsocket` (HTTP upgrade, binary
//!   frames; path default "/").
//!
//! Deviations (explicit): shadowsocks 2022-blake3 and stream-cipher
//! methods, plugin, multiplex, udp_over_tcp, vless vision padding data
//! plane (header addon only), utls/reality/ech, ws early data, and
//! non-ws transports are unimplemented and error out (config layer or
//! dial time), never silently faked.

use crate::{msg, BoxStream, CoreError, Target};
use aes_gcm::aead::{Aead, KeyInit};
use singbox_config::{TlsOptions, Transport};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn socksaddr(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(0x03);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// common/tls client: server_name defaults to the server address.
#[allow(deprecated)]
pub async fn tls_wrap(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| msg(format!("tls config: {e}")))?;
    let mut config = if tls.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = tls.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    // disable_sni: IP ServerName makes rustls omit SNI; verification then
    // needs insecure (official Go can verify against server_name instead).
    let name_str = if tls.disable_sni {
        if !tls.insecure {
            return Err(msg("tls disable_sni without insecure is unimplemented"));
        }
        "127.0.0.1".to_string()
    } else {
        tls.server_name
            .clone()
            .unwrap_or_else(|| server.to_string())
    };
    let name = rustls::pki_types::ServerName::try_from(name_str.as_str())
        .map_err(|_| msg(format!("invalid tls server_name {name_str}")))?
        .to_owned();
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    Ok(Box::pin(tls_stream))
}

#[derive(Debug)]
struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _ee: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _now: rustls::pki_types::UnixTime,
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
    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("getrandom");
    buf
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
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

/// transport/v2raywebsocket client: HTTP upgrade + masked binary frames.
pub async fn ws_wrap(
    mut stream: BoxStream,
    transport: &Transport,
    host: &str,
) -> Result<BoxStream, CoreError> {
    let Transport::WebSocket { path, headers } = transport;
    let path = path.as_deref().unwrap_or("/");
    let key = base64_encode(&random_bytes(16));
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    // Read response head; keep any bytes past it as first frame data.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("ws: empty upgrade response"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(msg("ws: upgrade response too large"));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    if !head.starts_with("HTTP/1.1 101") {
        return Err(msg(format!(
            "ws: upgrade rejected: {}",
            head.lines().next().unwrap_or("")
        )));
    }
    let leftover = buf[head_end..].to_vec();
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    // app -> ws frames (masked, binary)
    tokio::spawn(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mask = random_bytes(4);
                    let mut frame = vec![0x82u8];
                    if n < 126 {
                        frame.push(0x80 | n as u8);
                    } else if n <= 0xFFFF {
                        frame.push(0x80 | 126);
                        frame.extend_from_slice(&(n as u16).to_be_bytes());
                    } else {
                        frame.push(0x80 | 127);
                        frame.extend_from_slice(&(n as u64).to_be_bytes());
                    }
                    frame.extend_from_slice(&mask);
                    frame.extend(buf[..n].iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    // ws frames -> app
    tokio::spawn(async move {
        let mut pending = leftover;
        let mut chunk = [0u8; 16 * 1024];
        'outer: loop {
            // Parse one frame from pending, refilling as needed.
            let frame = loop {
                if let Some(f) = try_parse_frame(&mut pending) {
                    break f;
                }
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                }
            };
            let (opcode, payload) = frame;
            match opcode {
                0x0..=0x2 => {
                    if app_wr.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                0x8 => break,
                _ => {} // ping/pong: official replies pong; omitted, servers tolerate
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

/// Returns (opcode, payload) if a full frame is buffered.
fn try_parse_frame(buf: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    let mut len = (buf[1] & 0x7F) as usize;
    let mut pos = 2;
    if len == 126 {
        if buf.len() < pos + 2 {
            return None;
        }
        len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
    } else if len == 127 {
        if buf.len() < pos + 8 {
            return None;
        }
        len = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
    }
    let mask = if masked {
        if buf.len() < pos + 4 {
            return None;
        }
        let m: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
        pos += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < pos + len {
        return None;
    }
    let mut payload: Vec<u8> = buf.drain(..pos + len).skip(pos).collect();
    if let Some(mask) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Some((opcode, payload))
}

/// Layer tls + transport like official outbound constructors.
pub async fn wrap_tls_transport(
    mut stream: BoxStream,
    tls: Option<&TlsOptions>,
    transport: Option<&Transport>,
    server: &str,
) -> Result<BoxStream, CoreError> {
    if let Some(tls) = tls.filter(|t| t.enabled) {
        stream = tls_wrap(stream, tls, server).await?;
    }
    if let Some(transport) = transport {
        let host = tls
            .and_then(|t| t.server_name.clone())
            .unwrap_or_else(|| server.to_string());
        stream = ws_wrap(stream, transport, &host).await?;
    }
    Ok(stream)
}

pub async fn vless_dial(
    mut stream: BoxStream,
    uuid: &str,
    flow: Option<&str>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let mut header = vec![0u8]; // version
    header.extend_from_slice(&parse_uuid(uuid));
    if let Some(flow) = flow {
        // addons protobuf: field 1 (flow), wire type 2.
        let mut addons = vec![(1 << 3) | 2, flow.len() as u8];
        addons.extend_from_slice(flow.as_bytes());
        header.push(addons.len() as u8);
        header.extend_from_slice(&addons);
    } else {
        header.push(0);
    }
    header.push(0x01); // CommandTCP (sing-vmess protocol.go)
                       // vmess AddressSerializer: port first, then address.
    header.extend_from_slice(&target.port.to_be_bytes());
    header.extend_from_slice(&vmess_addr(&target.host));
    stream.write_all(&header).await?;
    Ok(stream)
}

fn vmess_addr(host: &str) -> Vec<u8> {
    // sing-vmess AddressSerializer types: 1=ipv4, 2=domain, 3=ipv6.
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(3);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(2);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out
}

fn parse_uuid(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() == 32 {
        let mut out = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                Ok(b) => out[i] = b,
                Err(_) => ok = false,
            }
        }
        if ok {
            return out;
        }
    }
    // sing-vmess/vless/client.go: uuid.NewV5(uuid.Nil, userId).
    use sha1::Digest;
    let mut hasher = sha1::Sha1::new();
    hasher.update([0u8; 16]);
    hasher.update(s.as_bytes());
    let hash = hasher.finalize();
    let mut out: [u8; 16] = hash[..16].try_into().unwrap();
    out[6] = (out[6] & 0x0F) | 0x50;
    out[8] = (out[8] & 0x3F) | 0x80;
    out
}

pub async fn trojan_dial(
    mut stream: BoxStream,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    use sha2::Digest;
    let hash = sha2::Sha224::digest(password.as_bytes());
    let mut header = hex_encode(&hash).into_bytes();
    header.extend_from_slice(b"\r\n");
    header.push(0x01); // CommandTCP, transport/trojan/protocol.go
    header.extend_from_slice(&socksaddr(&target.host, target.port));
    header.extend_from_slice(b"\r\n");
    stream.write_all(&header).await?;
    Ok(stream)
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- Shadowsocks AEAD (shadowaead) ----

enum Cipher {
    Aes128(aes_gcm::Aes128Gcm),
    Aes192(aes_gcm::AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>),
    Aes256(aes_gcm::Aes256Gcm),
    ChaCha(chacha20poly1305::ChaCha20Poly1305),
    XChaCha(chacha20poly1305::XChaCha20Poly1305),
}

impl Cipher {
    fn nonce_len(&self) -> usize {
        match self {
            Cipher::XChaCha(_) => 24,
            _ => 12,
        }
    }
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
        match self {
            Cipher::Aes128(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::Aes192(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::Aes256(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::ChaCha(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
            Cipher::XChaCha(c) => c.encrypt(nonce.into(), plaintext).unwrap(),
        }
    }
    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let r = match self {
            Cipher::Aes128(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::Aes192(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::Aes256(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::ChaCha(c) => c.decrypt(nonce.into(), ciphertext),
            Cipher::XChaCha(c) => c.decrypt(nonce.into(), ciphertext),
        };
        r.map_err(|_| msg("shadowsocks: AEAD decrypt failed"))
    }
}

fn ss_key_len(method: &str) -> Option<usize> {
    match method {
        "aes-128-gcm" => Some(16),
        "aes-192-gcm" => Some(24),
        "aes-256-gcm" | "chacha20-ietf-poly1305" | "xchacha20-ietf-poly1305" => Some(32),
        _ => None,
    }
}

/// EVP_BytesToKey with MD5, no salt, 1 iteration (shadowaead Key()).
fn evp_bytes_to_key(password: &str, key_len: usize) -> Vec<u8> {
    use md5::Digest;
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = md5::Md5::new();
        h.update(&prev);
        h.update(password.as_bytes());
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn ss_cipher(method: &str, subkey: &[u8]) -> Cipher {
    match method {
        "aes-128-gcm" => Cipher::Aes128(aes_gcm::Aes128Gcm::new(subkey.into())),
        "aes-192-gcm" => Cipher::Aes192(aes_gcm::AesGcm::new(subkey.into())),
        "aes-256-gcm" => Cipher::Aes256(aes_gcm::Aes256Gcm::new(subkey.into())),
        "chacha20-ietf-poly1305" => {
            Cipher::ChaCha(chacha20poly1305::ChaCha20Poly1305::new(subkey.into()))
        }
        _ => Cipher::XChaCha(chacha20poly1305::XChaCha20Poly1305::new(subkey.into())),
    }
}

fn ss_subkey(master: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let hk = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), master);
    let mut out = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut out).unwrap();
    out
}

fn nonce(counter: u64, len: usize) -> Vec<u8> {
    let mut n = vec![0u8; len];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

pub async fn shadowsocks_dial(
    mut stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let addr = socksaddr(&target.host, target.port);
    if method == "none" {
        stream.write_all(&addr).await?;
        return Ok(stream);
    }
    let Some(key_len) = ss_key_len(method) else {
        return Err(msg(format!(
            "shadowsocks method {method} unimplemented (AEAD classic + none only; 2022-blake3/stream ciphers pending)"
        )));
    };
    let master = evp_bytes_to_key(password, key_len);
    let salt = random_bytes(key_len);
    let enc = ss_cipher(method, &ss_subkey(&master, &salt, key_len));
    stream.write_all(&salt).await?;
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    let method_w = method.to_string();
    // app -> encrypted chunks; first chunk carries the address header.
    tokio::spawn(async move {
        let mut counter = 0u64;
        let mut first = Some(addr);
        let mut buf = [0u8; 0x3FFF];
        loop {
            let payload = match first.take() {
                Some(mut header) => match app_rd.read(&mut buf).await {
                    Ok(0) => header,
                    Ok(n) => {
                        header.extend_from_slice(&buf[..n]);
                        header
                    }
                    Err(_) => break,
                },
                None => match app_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf[..n].to_vec(),
                },
            };
            for chunk in payload.chunks(0x3FFF) {
                let len_ct = enc.encrypt(
                    &nonce(counter, enc.nonce_len()),
                    &(chunk.len() as u16).to_be_bytes(),
                );
                counter += 1;
                let body_ct = enc.encrypt(&nonce(counter, enc.nonce_len()), chunk);
                counter += 1;
                if wr.write_all(&len_ct).await.is_err() || wr.write_all(&body_ct).await.is_err() {
                    return;
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    // encrypted chunks -> app; first reads server salt.
    tokio::spawn(async move {
        let mut salt = vec![0u8; key_len];
        if rd.read_exact(&mut salt).await.is_err() {
            return;
        }
        let dec = ss_cipher(&method_w, &ss_subkey(&master, &salt, key_len));
        let mut counter = 0u64;
        loop {
            let mut len_ct = [0u8; 18];
            if rd.read_exact(&mut len_ct).await.is_err() {
                break;
            }
            let Ok(len_pt) = dec.decrypt(&nonce(counter, dec.nonce_len()), &len_ct) else {
                break;
            };
            counter += 1;
            let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if len > 0x3FFF {
                break;
            }
            let mut body_ct = vec![0u8; len + 16];
            if rd.read_exact(&mut body_ct).await.is_err() {
                break;
            }
            let Ok(body) = dec.decrypt(&nonce(counter, dec.nonce_len()), &body_ct) else {
                break;
            };
            counter += 1;
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

pub fn is_ip(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}
