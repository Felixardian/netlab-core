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
//! - HTTP outbound: `option/simple.go` HTTPOutboundOptions,
//!   `protocol/http/outbound.go`, `transport/http/client.go`
//!   connect() (CONNECT request, Proxy-Connection: Keep-Alive,
//!   Proxy-Authorization Basic only when username set, User-Agent
//!   suppressed unless configured, Host header override, path,
//!   status errors 407/405/other). HTTP/2 and HTTP/3 CONNECT are
//!   unimplemented and error at config time; version 0/1 run
//!   HTTP/1 (official 0 resolves to 2 with fallback to 1).
//!
//! Shadowsocks 2022: sagernet/sing-shadowsocks `shadowaead_2022`
//! (protocol.go: base64 PSK list, blake3 session/identity subkeys,
//! extended identity headers, fixed+variable request header, response
//! header validation) over `shadowaead` chunk framing.
//!
//! Deviations (explicit): shadowsocks stream-cipher methods, plugin,
//! udp_over_tcp are unimplemented and error out (config layer or
//! dial time), never silently faked. Vision padding: see vision.rs
//! (no direct splice). SS2022 app-data chunk size is 0x3FFF (official
//! writer allows up to MaxPacketSize); wire format identical.

use aes_gcm::aead::{Aead, KeyInit};
use common::{msg, socksaddr, BoxStream, CoreError, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::stream::{base64_encode, random_bytes};

pub async fn vless_dial(
    mut stream: BoxStream,
    uuid: &str,
    flow: Option<&str>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let mut header = vec![0u8]; // version
    header.extend_from_slice(&parse_uuid_pub(uuid));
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
    header.extend_from_slice(&vmess_addr_pub(&target.host));
    stream.write_all(&header).await?;
    let vision_uuid = if flow == Some("xtls-rprx-vision") {
        Some(parse_uuid_pub(uuid))
    } else {
        None
    };
    Ok(super::vision::wrap_vless_response(stream, vision_uuid))
}

pub fn vmess_addr_pub(host: &str) -> Vec<u8> {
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

pub fn parse_uuid_pub(s: &str) -> [u8; 16] {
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

/// Stream with bytes already read past the CONNECT response
/// headers prepended (transport/http/client.go CachedConn).
struct PrefixedStream {
    prefix: std::collections::VecDeque<u8>,
    inner: BoxStream,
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

pub struct HttpParams<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub path: &'a str,
    pub headers: &'a [(String, String)],
}

/// HTTP/1 CONNECT (transport/http/client.go connect).
pub async fn http_connect_dial(
    mut stream: BoxStream,
    params: &HttpParams<'_>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let destination = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let host_header = params
        .headers
        .iter()
        .find(|(k, v)| k.eq_ignore_ascii_case("host") && !v.is_empty())
        .map(|(_, v)| v.clone());
    let mut request_target = destination.clone();
    if !params.path.is_empty() {
        if params.path.starts_with('/') {
            request_target.push_str(params.path);
        } else {
            request_target.push('/');
            request_target.push_str(params.path);
        }
    }
    let mut request = format!("CONNECT {request_target} HTTP/1.1\r\n");
    // Go http.Request.Write emits Host first; a configured Host
    // header replaces the destination authority.
    request.push_str(&format!(
        "Host: {}\r\n",
        host_header.as_deref().unwrap_or(&destination)
    ));
    request.push_str("Proxy-Connection: Keep-Alive\r\n");
    if !params.username.is_empty() {
        let credentials = format!("{}:{}", params.username, params.password);
        request.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(credentials.as_bytes())
        ));
    }
    for (name, value) in params.headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| msg(format!("write request: {e}")))?;

    // Read response headers; keep any bytes past them.
    let mut buf: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    let header_end = loop {
        if buf.len() > 64 * 1024 {
            return Err(msg("read response: headers too large"));
        }
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| msg(format!("read response: {e}")))?;
        if n == 0 {
            return Err(msg("read response: unexpected EOF"));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break buf.len();
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let status_line = head.lines().next().unwrap_or_default().to_string();
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| msg(format!("read response: invalid status line: {status_line}")))?;
    // transport/http/client.go statusError.
    match status_code {
        200 => {}
        407 => return Err(msg("authentication required")),
        405 => return Err(msg("method not allowed")),
        _ => {
            let status = status_line
                .split_once(' ')
                .map(|(_, rest)| rest)
                .unwrap_or(&status_line)
                .to_string();
            return Err(msg(format!("unexpected status: {status}")));
        }
    }
    let leftover: std::collections::VecDeque<u8> = buf[header_end..].iter().copied().collect();
    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::pin(PrefixedStream {
            prefix: leftover,
            inner: stream,
        }))
    }
}

/// transport/trojan/protocol.go Key: hex(sha224(password)).
pub fn trojan_key_hex(password: &str) -> String {
    use sha2::Digest;
    hex_encode(&sha2::Sha224::digest(password.as_bytes()))
}

pub async fn trojan_dial(
    mut stream: BoxStream,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let mut header = trojan_key_hex(password).into_bytes();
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

pub enum Cipher {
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
    if method.starts_with("2022-blake3-") {
        return shadowsocks2022_dial(stream, method, password, target).await;
    }
    let Some(key_len) = ss_key_len(method) else {
        return Err(msg(format!(
            "shadowsocks method {method} unimplemented (AEAD classic + 2022-blake3 + none only; stream ciphers pending)"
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

fn base64_decode_std(s: &str) -> Result<Vec<u8>, CoreError> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(msg("shadowsocks 2022: decode key: bad base64 length"));
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, c) in chunk.iter().enumerate() {
            if *c == b'=' {
                pad += 1;
            } else if pad > 0 {
                return Err(msg("shadowsocks 2022: decode key: bad base64"));
            } else {
                vals[i] = T
                    .iter()
                    .position(|t| t == c)
                    .ok_or_else(|| msg("shadowsocks 2022: decode key: bad base64"))?
                    as u32;
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

fn blake3_derive(context: &str, material: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(material);
    let mut out = vec![0u8; out_len];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn ss2022_cipher(method: &str, key: &[u8]) -> Cipher {
    match method {
        "2022-blake3-aes-128-gcm" => Cipher::Aes128(aes_gcm::Aes128Gcm::new(key.into())),
        "2022-blake3-aes-256-gcm" => Cipher::Aes256(aes_gcm::Aes256Gcm::new(key.into())),
        _ => Cipher::ChaCha(chacha20poly1305::ChaCha20Poly1305::new(key.into())),
    }
}

fn aes_block_encrypt(key: &[u8], block: &mut [u8; 16]) {
    use aes::cipher::{BlockEncrypt, KeyInit as _};
    match key.len() {
        16 => aes::Aes128::new(key.into()).encrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).encrypt_block(block.into()),
    }
}

pub fn aes_block_encrypt_pub(key: &[u8], block: &mut [u8; 16]) {
    aes_block_encrypt(key, block)
}

pub fn aes_block_decrypt_pub(key: &[u8], block: &mut [u8; 16]) {
    use aes::cipher::{BlockDecrypt, KeyInit as _};
    match key.len() {
        16 => aes::Aes128::new(key.into()).decrypt_block(block.into()),
        _ => aes::Aes256::new(key.into()).decrypt_block(block.into()),
    }
}

/// AEAD seal/open helpers for the UDP codecs in `udp.rs`.
pub fn cipher_encrypt(cipher: &Cipher, nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
    cipher.encrypt(nonce, plaintext)
}

pub fn cipher_decrypt(
    cipher: &Cipher,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    cipher.decrypt(nonce, ciphertext)
}

pub fn ss2022_cipher_pub(method: &str, key: &[u8]) -> Cipher {
    ss2022_cipher(method, key)
}

/// XChaCha20-Poly1305 with the raw PSK (shadowaead_2022 udpCipher).
pub fn ss2022_xchacha(psk: &[u8]) -> Cipher {
    Cipher::XChaCha(chacha20poly1305::XChaCha20Poly1305::new(psk.into()))
}

/// Session subkey (shadowaead_2022 SessionKey).
pub fn ss2022_session_key(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut material = psk.to_vec();
    material.extend_from_slice(salt);
    blake3_derive("shadowsocks 2022 session subkey", &material, key_len)
}

/// PSK list parsing/validation shared by TCP and UDP
/// (shadowaead_2022 NewWithPassword/New): returns
/// (key_len, psk_list, psk_hash for identity headers).
#[allow(clippy::type_complexity)]
pub fn ss2022_psk_list(
    method: &str,
    password: &str,
) -> Result<(usize, Vec<Vec<u8>>, Vec<[u8; 16]>), CoreError> {
    if password.is_empty() {
        return Err(msg("shadowsocks 2022: missing psk"));
    }
    let key_len = if method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    let mut psk_list: Vec<Vec<u8>> = Vec::new();
    for part in password.split(':') {
        psk_list.push(base64_decode_std(part)?);
    }
    if method == "2022-blake3-chacha20-poly1305" && psk_list.len() > 1 {
        return Err(msg(
            "shadowsocks 2022: chacha20-poly1305 does not support multiple psks",
        ));
    }
    for psk in psk_list.iter_mut() {
        if psk.len() < key_len {
            return Err(msg("shadowsocks 2022: bad key (psk too short)"));
        } else if psk.len() > key_len {
            use sha2::Digest;
            *psk = sha2::Sha256::digest(&*psk)[..key_len].to_vec();
        }
    }
    let psk_hash: Vec<[u8; 16]> = psk_list[1..]
        .iter()
        .map(|psk| blake3::hash(psk).as_bytes()[..16].try_into().unwrap())
        .collect();
    Ok((key_len, psk_list, psk_hash))
}

fn ss_chunk_encrypt(cipher: &Cipher, counter: &mut u64, data: &[u8]) -> Vec<u8> {
    let mut out = cipher.encrypt(&nonce(*counter, 12), &(data.len() as u16).to_be_bytes());
    *counter += 1;
    out.extend_from_slice(&cipher.encrypt(&nonce(*counter, 12), data));
    *counter += 1;
    out
}

async fn ss_chunk_decrypt(
    rd: &mut tokio::io::ReadHalf<BoxStream>,
    cipher: &Cipher,
    counter: &mut u64,
) -> Result<Vec<u8>, CoreError> {
    let mut len_ct = [0u8; 18];
    rd.read_exact(&mut len_ct).await?;
    let len_pt = cipher.decrypt(&nonce(*counter, 12), &len_ct)?;
    *counter += 1;
    let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
    let mut body_ct = vec![0u8; len + 16];
    rd.read_exact(&mut body_ct).await?;
    let body = cipher.decrypt(&nonce(*counter, 12), &body_ct)?;
    *counter += 1;
    Ok(body)
}

async fn shadowsocks2022_dial(
    mut stream: BoxStream,
    method: &str,
    password: &str,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let (key_len, psk_list, psk_hash) = ss2022_psk_list(method, password)?;
    let salt = random_bytes(key_len);
    let last_psk = psk_list.last().unwrap().clone();
    let session_key = move |salt: &[u8]| {
        let mut material = last_psk.clone();
        material.extend_from_slice(salt);
        blake3_derive("shadowsocks 2022 session subkey", &material, key_len)
    };
    let enc = ss2022_cipher(method, &session_key(&salt));

    // writeRequest: salt + identity headers + fixed chunk + variable chunk.
    let mut request = salt.clone();
    if psk_list.len() > 1 {
        for (i, psk) in psk_list.iter().enumerate() {
            let mut material = vec![0u8; key_len * 2];
            material[..key_len].copy_from_slice(psk);
            material[key_len..].copy_from_slice(&salt);
            let identity_subkey =
                blake3_derive("shadowsocks 2022 identity subkey", &material, key_len);
            let mut header = psk_hash[i];
            aes_block_encrypt(&identity_subkey, &mut header);
            request.extend_from_slice(&header);
            if i == psk_list.len() - 2 {
                break;
            }
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Padding: payload empty at dial, official picks 1..=900.
    let padding_len = 1 + (u16::from_be_bytes(random_bytes(2).try_into().unwrap()) % 900) as usize;
    let addr = socksaddr(&target.host, target.port);
    let variable_len = addr.len() + 2 + padding_len;
    let mut fixed = vec![0u8]; // HeaderTypeClient
    fixed.extend_from_slice(&now.to_be_bytes());
    fixed.extend_from_slice(&(variable_len as u16).to_be_bytes());
    let mut variable = addr;
    variable.extend_from_slice(&(padding_len as u16).to_be_bytes());
    variable.resize(variable.len() + padding_len, 0);
    let mut counter = 0u64;
    request.extend_from_slice(&ss_chunk_encrypt(&enc, &mut counter, &fixed));
    request.extend_from_slice(&ss_chunk_encrypt(&enc, &mut counter, &variable));
    stream.write_all(&request).await?;

    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    tokio::spawn(async move {
        let mut buf = [0u8; 0x3FFF];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = ss_chunk_encrypt(&enc, &mut counter, &buf[..n]);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    let method_owned = method.to_string();
    tokio::spawn(async move {
        // readResponse validation.
        let mut resp_salt = vec![0u8; key_len];
        if rd.read_exact(&mut resp_salt).await.is_err() {
            return;
        }
        let dec = ss2022_cipher(&method_owned, &session_key(&resp_salt));
        let mut rcounter = 0u64;
        let Ok(fixed) = ss_chunk_decrypt(&mut rd, &dec, &mut rcounter).await else {
            return;
        };
        if fixed.len() != 1 + 8 + key_len + 2 || fixed[0] != 1 {
            return; // bad header type
        }
        let epoch = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if now.abs_diff(epoch) > 30 {
            return; // bad timestamp
        }
        if fixed[9..9 + key_len] != salt[..] {
            return; // bad request salt
        }
        let var_len =
            u16::from_be_bytes(fixed[9 + key_len..11 + key_len].try_into().unwrap()) as usize;
        let Ok(variable) = ss_chunk_decrypt(&mut rd, &dec, &mut rcounter).await else {
            return;
        };
        if variable.len() != var_len {
            return;
        }
        while let Ok(body) = ss_chunk_decrypt(&mut rd, &dec, &mut rcounter).await {
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    Ok(Box::pin(app))
}

// ---- Shadowsocks classic UDP (shadowaead clientPacketConn) ----

pub fn ss_udp_supported(method: &str) -> bool {
    ss_key_len(method).is_some()
}

/// Per-packet salt + AEAD(socksaddr || payload) with zero nonce.
pub fn ss_udp_encode(
    method: &str,
    password: &str,
    dst: &common::UdpAddr,
    payload: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let key_len = ss_key_len(method)
        .ok_or_else(|| msg(format!("shadowsocks method {method} unimplemented")))?;
    let master = evp_bytes_to_key(password, key_len);
    let salt = random_bytes(key_len);
    let cipher = ss_cipher(method, &ss_subkey(&master, &salt, key_len));
    let mut plain = socksaddr(&dst.host, dst.port);
    plain.extend_from_slice(payload);
    let mut out = salt;
    out.extend_from_slice(&cipher.encrypt(&nonce(0, cipher.nonce_len()), &plain));
    Ok(out)
}

pub fn ss_udp_decode(
    method: &str,
    password: &str,
    packet: &[u8],
) -> Result<(common::UdpAddr, Vec<u8>), CoreError> {
    let key_len = ss_key_len(method)
        .ok_or_else(|| msg(format!("shadowsocks method {method} unimplemented")))?;
    if packet.len() < key_len {
        return Err(msg("shadowsocks udp: packet too short"));
    }
    let master = evp_bytes_to_key(password, key_len);
    let cipher = ss_cipher(method, &ss_subkey(&master, &packet[..key_len], key_len));
    let plain = cipher.decrypt(&nonce(0, cipher.nonce_len()), &packet[key_len..])?;
    let (dst, used) = common::parse_socksaddr(&plain)?;
    Ok((dst, plain[used..].to_vec()))
}

/// VLESS packet request (sing-vmess vless/protocol.go
/// WritePacketRequest): version, uuid, zero addons (flow addons
/// are commented out upstream for packet requests), CommandUDP,
/// vmess addrport. Payload length-prefixing is the caller's job.
pub async fn vless_packet_request(
    stream: &mut BoxStream,
    uuid: &str,
    host: &str,
    port: u16,
) -> Result<(), CoreError> {
    let mut header = vec![0u8];
    header.extend_from_slice(&parse_uuid_pub(uuid));
    header.push(0); // addons length
    header.push(0x02); // CommandUDP
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&vmess_addr_pub(host));
    stream.write_all(&header).await?;
    Ok(())
}

// ---- Shadowsocks server (sing-shadowsocks shadowaead /
// shadowaead_2022 server side, reversed from the client above) ----

/// Accept one shadowsocks TCP connection: try each password
/// (users), decrypt the first chunk, parse the socksaddr header.
/// Returns the plaintext stream (leftover included), target and
/// matched password index. Wrong password = decrypt failure for
/// every candidate, connection dropped (official behavior).
pub async fn shadowsocks_accept(
    mut stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    if method == "none" {
        let mut buf = vec![0u8; 512];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(msg("shadowsocks: empty connection"));
        }
        buf.truncate(n);
        let (dst, used) = common::parse_socksaddr(&buf)?;
        let leftover = buf[used..].to_vec();
        return Ok((prepend(leftover, stream), dst, 0));
    }
    if method.starts_with("2022-blake3-") {
        return shadowsocks2022_accept(stream, method, passwords).await;
    }
    let Some(key_len) = ss_key_len(method) else {
        return Err(msg(format!("shadowsocks method {method} unimplemented")));
    };
    let mut salt = vec![0u8; key_len];
    stream.read_exact(&mut salt).await?;
    // First chunk: len_ct(18) + body_ct. Read len with each key.
    let mut len_ct = [0u8; 18];
    stream.read_exact(&mut len_ct).await?;
    let mut matched: Option<(usize, Cipher, usize)> = None;
    for (index, password) in passwords.iter().enumerate() {
        let master = evp_bytes_to_key(password, key_len);
        let dec = ss_cipher(method, &ss_subkey(&master, &salt, key_len));
        if let Ok(len_pt) = dec.decrypt(&nonce(0, dec.nonce_len()), &len_ct) {
            let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if len <= 0x3FFF {
                matched = Some((index, dec, len));
                break;
            }
        }
    }
    let (index, dec, first_len) =
        matched.ok_or_else(|| msg("shadowsocks: AEAD decrypt failed (bad password)"))?;
    let mut body_ct = vec![0u8; first_len + 16];
    stream.read_exact(&mut body_ct).await?;
    let first = dec.decrypt(&nonce(1, dec.nonce_len()), &body_ct)?;
    let (dst, used) = common::parse_socksaddr(&first)?;
    let leftover = first[used..].to_vec();

    // Response direction: own salt + chunk writer.
    let master = evp_bytes_to_key(&passwords[index], key_len);
    let resp_salt = random_bytes(key_len);
    let enc = ss_cipher(method, &ss_subkey(&master, &resp_salt, key_len));
    stream.write_all(&resp_salt).await?;

    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    tokio::spawn(async move {
        if !leftover.is_empty() && app_wr.write_all(&leftover).await.is_err() {
            return;
        }
        let mut counter = 2u64;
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
    tokio::spawn(async move {
        let mut counter = 0u64;
        let mut buf = [0u8; 0x3FFF];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    for chunk in buf[..n].chunks(0x3FFF) {
                        let len_ct = enc.encrypt(
                            &nonce(counter, enc.nonce_len()),
                            &(chunk.len() as u16).to_be_bytes(),
                        );
                        counter += 1;
                        let body_ct = enc.encrypt(&nonce(counter, enc.nonce_len()), chunk);
                        counter += 1;
                        if wr.write_all(&len_ct).await.is_err()
                            || wr.write_all(&body_ct).await.is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    Ok((Box::pin(app), dst, index))
}

fn prepend(prefix: Vec<u8>, inner: BoxStream) -> BoxStream {
    crate::inbound::server::prefixed(prefix, inner)
}

async fn shadowsocks2022_accept(
    mut stream: BoxStream,
    method: &str,
    passwords: &[String],
) -> Result<(BoxStream, common::UdpAddr, usize), CoreError> {
    // Server PSK is the first (identity) key; user PSKs follow in
    // the client list. With a single configured password the
    // client must present exactly it. Multi-user: each configured
    // password is tried as the session PSK (identity headers for
    // intermediate keys are consumed when present).
    let key_len = if method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    let mut salt = vec![0u8; key_len];
    stream.read_exact(&mut salt).await?;
    // Peek identity headers + fixed chunk: we must decide how
    // many identity headers precede the fixed chunk. Try 0..=8
    // headers against each password by buffering.
    let mut buffered: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    // Incremental: the client may send only the header and wait
    // for the response, so parse as soon as enough bytes arrive
    // instead of buffering a fixed amount.
    let mut found: Option<(usize, Cipher, usize, Vec<u8>)> = None;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while found.is_none() {
        'outer: for (index, password) in passwords.iter().enumerate() {
            let Ok((_, psk_list, _)) = ss2022_psk_list(method, password) else {
                continue;
            };
            let last_psk = psk_list.last().unwrap().clone();
            let session_key = ss2022_session_key(&last_psk, &salt, key_len);
            let dec = ss2022_cipher(method, &session_key);
            for identity_count in 0..=8usize {
                let offset = identity_count * 16;
                if buffered.len() < offset + 18 {
                    continue;
                }
                let Ok(len_pt) = dec.decrypt(&nonce(0, 12), &buffered[offset..offset + 18]) else {
                    continue;
                };
                let len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                if len != 11 {
                    continue;
                }
                if buffered.len() < offset + 18 + len + 16 {
                    continue;
                }
                let Ok(fixed) = dec.decrypt(
                    &nonce(1, 12),
                    &buffered[offset + 18..offset + 18 + len + 16],
                ) else {
                    continue;
                };
                if fixed.len() != 11 || fixed[0] != 0 {
                    continue;
                }
                let epoch = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                if now.abs_diff(epoch) > 30 {
                    continue;
                }
                let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
                found = Some((index, dec, offset + 18 + len + 16, {
                    let mut v = Vec::new();
                    v.extend_from_slice(&(var_len as u16).to_be_bytes());
                    v
                }));
                break 'outer;
            }
        }
        if found.is_some() {
            break;
        }
        if buffered.len() > 16 * 8 + 18 + 27 + 4096 {
            break;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buffered.extend_from_slice(&chunk[..n]),
        }
    }
    let (index, dec, mut consumed, var_len_bytes) =
        found.ok_or_else(|| msg("shadowsocks 2022: bad request header (bad password)"))?;
    let var_len = u16::from_be_bytes([var_len_bytes[0], var_len_bytes[1]]) as usize;
    // Variable chunk (counter 2,3).
    let need = consumed + 18 + var_len + 16;
    while buffered.len() < need {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("shadowsocks 2022: truncated variable header"));
        }
        buffered.extend_from_slice(&chunk[..n]);
    }
    let len_pt = dec.decrypt(&nonce(2, 12), &buffered[consumed..consumed + 18])?;
    let vlen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
    if vlen != var_len {
        return Err(msg("shadowsocks 2022: variable header length mismatch"));
    }
    let variable = dec.decrypt(
        &nonce(3, 12),
        &buffered[consumed + 18..consumed + 18 + var_len + 16],
    )?;
    consumed += 18 + var_len + 16;
    let (dst, used) = common::parse_socksaddr(&variable)?;
    // variable: socksaddr + padding_len u16 + padding.
    if variable.len() < used + 2 {
        return Err(msg("shadowsocks 2022: short variable header"));
    }
    let padding_len = u16::from_be_bytes([variable[used], variable[used + 1]]) as usize;
    if used + 2 + padding_len > variable.len() {
        return Err(msg("shadowsocks 2022: bad padding length"));
    }
    let leftover_cipher = buffered[consumed..].to_vec();

    // Response: salt + fixed(type1, ts, request salt, varlen=0)
    // + variable(empty) chunks, then app data.
    let (_, psk_list, _) = ss2022_psk_list(method, &passwords[index])?;
    let last_psk = psk_list.last().unwrap().clone();
    let resp_salt = random_bytes(key_len);
    let enc = ss2022_cipher(method, &ss2022_session_key(&last_psk, &resp_salt, key_len));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut fixed = vec![1u8];
    fixed.extend_from_slice(&now.to_be_bytes());
    fixed.extend_from_slice(&salt);
    fixed.extend_from_slice(&0u16.to_be_bytes());
    let mut counter = 0u64;
    let mut response = resp_salt.clone();
    response.extend_from_slice(&ss_chunk_encrypt(&enc, &mut counter, &fixed));
    response.extend_from_slice(&ss_chunk_encrypt(&enc, &mut counter, &[]));
    stream.write_all(&response).await?;

    let stream = prepend(leftover_cipher, stream);
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge);
    tokio::spawn(async move {
        let mut rcounter = 4u64;
        loop {
            let Ok(body) = ss_chunk_decrypt(&mut rd, &dec, &mut rcounter).await else {
                break;
            };
            if app_wr.write_all(&body).await.is_err() {
                break;
            }
        }
        let _ = app_wr.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 0x3FFF];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = ss_chunk_encrypt(&enc, &mut counter, &buf[..n]);
                    if wr.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
    });
    Ok((Box::pin(app), dst, index))
}
