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
//! multiplex, udp_over_tcp, vless vision padding data plane (header
//! addon only), utls/reality/ech, ws early data, and non-ws transports
//! are unimplemented and error out (config layer or dial time), never
//! silently faked. SS2022 app-data chunk size is 0x3FFF (official
//! writer allows up to MaxPacketSize); wire format identical.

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

#[allow(deprecated)]
pub(crate) fn tls_client_config(
    tls: &TlsOptions,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ClientConfig, CoreError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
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
    Ok(config)
}

fn tls_server_name(
    tls: &TlsOptions,
    server: &str,
) -> Result<rustls::pki_types::ServerName<'static>, CoreError> {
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
    Ok(rustls::pki_types::ServerName::try_from(name_str.as_str())
        .map_err(|_| msg(format!("invalid tls server_name {name_str}")))?
        .to_owned())
}

/// common/tls client: server_name defaults to the server address.
pub async fn tls_wrap(
    stream: BoxStream,
    tls: &TlsOptions,
    server: &str,
) -> Result<BoxStream, CoreError> {
    let config = tls_client_config(tls, rustls::DEFAULT_VERSIONS)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    Ok(Box::pin(tls_stream))
}

/// TLS handshake only, returning the raw underlying stream
/// (sing-shadowtls client.go v1/v2: handshake func result discarded,
/// data plane is the raw conn / record layer). Buffered plaintext
/// beyond the handshake is dropped, as in official.
pub async fn tls_handshake_raw<S>(
    stream: S,
    tls: &TlsOptions,
    server: &str,
    tls12_only: bool,
) -> Result<S, CoreError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let config = tls_client_config(tls, versions)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = tls_server_name(tls, server)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("tls handshake: {e}")))?;
    let (raw, _session) = tls_stream.into_inner();
    Ok(raw)
}

#[derive(Debug)]
pub(crate) struct InsecureVerifier;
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
    Ok(stream)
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

pub fn is_ip(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

// ---- Shadowsocks 2022 (shadowaead_2022) ----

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
    dst: &crate::udp::UdpAddr,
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
) -> Result<(crate::udp::UdpAddr, Vec<u8>), CoreError> {
    let key_len = ss_key_len(method)
        .ok_or_else(|| msg(format!("shadowsocks method {method} unimplemented")))?;
    if packet.len() < key_len {
        return Err(msg("shadowsocks udp: packet too short"));
    }
    let master = evp_bytes_to_key(password, key_len);
    let cipher = ss_cipher(method, &ss_subkey(&master, &packet[..key_len], key_len));
    let plain = cipher.decrypt(&nonce(0, cipher.nonce_len()), &packet[key_len..])?;
    let (dst, used) = crate::udp::parse_socksaddr(&plain)?;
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
