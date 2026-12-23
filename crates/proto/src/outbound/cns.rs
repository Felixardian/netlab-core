//! CNS outbound (SBR/reF1nd extension, not in official sing-box).
//!
//! Reference (Felixardian/sing-box branch SBR):
//! - `option/cns.go` CNSOutboundOptions (key/password/flag/headers).
//! - `protocol/cns/handshake.go`: defaults key="Meng",
//!   flag="httpUDP", CONNECT request with `<key>: <EncryptHost>`
//!   header, bare flag line for UDP, Host camouflage handling,
//!   sorted headers with Host/Dnt/Connection defaults, 32KiB cap.
//! - `protocol/cns/outbound.go`: handshake bounded by TCPTimeout,
//!   response must be HTTP 200, TCP stream wrapped in CnsConn,
//!   UDP resolves the destination to an IP first (frames carry IPs
//!   only).
//! - `transport/cns/enc.go`: Xorcrypt (byte ^= password[i%len] |
//!   (i%len)), EncryptHost = base64(xor(host || 0x00)) or plain host
//!   when password is empty.
//! - `transport/cns/tcp.go`: per-direction cipher positions.
//! - `transport/cns/udp.go`: frame = u16le body length, then
//!   [0,0,0,atyp(1=v4,3=v6),ip,port BE,payload], whole frame
//!   Xorcrypt-ed with a continuous position per direction.

use adapter::BoxFuture;
use common::{msg, BoxStream, CoreError, Target, UdpAddr};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use transport::stream::base64_encode;

pub struct CnsParams {
    pub server: String,
    pub key: String,
    pub password: String,
    pub flag: String,
    pub headers: Vec<(String, String)>,
}

/// protocol/cns/handshake.go defaults().
fn defaults(key: &str, flag: &str) -> Result<(String, String), CoreError> {
    let key = if key.is_empty() { "Meng" } else { key };
    let flag = if flag.is_empty() { "httpUDP" } else { flag };
    if !valid_token(key)
        || flag.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
        || flag.is_empty()
    {
        return Err(msg("invalid CNS key or UDP flag"));
    }
    Ok((key.to_string(), flag.to_string()))
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| (c as u32) > 32 && (c as u32) < 127 && !"()<>@,;:\\\"/[]?={}".contains(c))
}

/// transport/cns/enc.go Xorcrypt.
pub fn xorcrypt(data: &mut [u8], password: &[u8], mut sub: usize) -> usize {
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

/// transport/cns/enc.go EncryptHost.
pub fn encrypt_host(host: &str, password: &str) -> String {
    if password.is_empty() {
        return host.to_string();
    }
    let mut data = host.as_bytes().to_vec();
    data.push(0);
    xorcrypt(&mut data, password.as_bytes(), 0);
    base64_encode(&data)
}

/// protocol/cns/handshake.go requestHeader().
fn request_header(
    server: &str,
    target: &str,
    key: &str,
    password: &str,
    flag: &str,
    headers: &[(String, String)],
    udp: bool,
) -> Result<String, CoreError> {
    if target.contains(['\r', '\n']) {
        return Err(msg("invalid CNS destination"));
    }
    let camouflage = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default();
    let mut connect_target = "/".to_string();
    if !camouflage.is_empty() {
        if camouflage.contains([' ', '\t', '\r', '\n']) {
            return Err(msg("invalid CNS camouflage host"));
        }
        connect_target = camouflage.clone();
        // net.SplitHostPort fails -> JoinHostPort(trimmed, "443").
        let has_port = camouflage
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()));
        if !has_port {
            let host = camouflage.trim_matches(['[', ']']);
            connect_target = if host.contains(':') {
                format!("[{host}]:443")
            } else {
                format!("{host}:443")
            };
        }
    }
    let mut out = format!(
        "CONNECT {connect_target} HTTP/1.1\r\n{key}: {}\r\n",
        encrypt_host(target, password)
    );
    if udp {
        out.push_str(flag);
        out.push_str("\r\n");
    }
    // defaults map, user headers override (canonical keys), sorted.
    let mut merged: Vec<(String, Vec<String>)> = vec![
        ("Connection".into(), vec!["keep-alive".into()]),
        ("Dnt".into(), vec!["1".into()]),
        ("Host".into(), vec![server.to_string()]),
    ];
    for (name, value) in headers {
        if !valid_token(name) || value.contains(['\r', '\n']) {
            return Err(msg(format!("invalid CNS header {name:?}")));
        }
        let canonical = canonical_header_key(name);
        match merged.iter_mut().find(|(k, _)| *k == canonical) {
            Some((_, values)) => {
                if !values.contains(value) {
                    values.push(value.clone());
                }
            }
            None => merged.push((canonical, vec![value.clone()])),
        }
    }
    // A user header replaces the default values entirely upstream
    // (defaults[CanonicalHeaderKey(k)] = values); redo that here:
    // values collected above for default keys may mix, so rebuild.
    let mut final_headers: Vec<(String, Vec<String>)> = Vec::new();
    for (name, _) in headers {
        let canonical = canonical_header_key(name);
        if final_headers.iter().any(|(k, _)| *k == canonical) {
            continue;
        }
        let values: Vec<String> = headers
            .iter()
            .filter(|(k, _)| canonical_header_key(k) == canonical)
            .map(|(_, v)| v.clone())
            .collect();
        final_headers.push((canonical, values));
    }
    for (name, values) in merged {
        if !final_headers.iter().any(|(k, _)| *k == name) {
            final_headers.push((name, values));
        }
    }
    final_headers.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, values) in &final_headers {
        for value in values {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    out.push_str("\r\n");
    if out.len() > 32 * 1024 {
        return Err(msg("CNS handshake too large"));
    }
    Ok(out)
}

/// net/http CanonicalHeaderKey.
fn canonical_header_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for c in name.chars() {
        if upper {
            out.extend(c.to_uppercase());
        } else {
            out.extend(c.to_lowercase());
        }
        upper = c == '-';
    }
    out
}

fn target_string(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// protocol/cns/outbound.go handshake(): write request, read HTTP
/// response head (must be 200), keep any buffered bytes.
async fn handshake(
    stream: BoxStream,
    params: &CnsParams,
    host: &str,
    port: u16,
    udp: bool,
) -> Result<BoxStream, CoreError> {
    // protocol/cns/outbound.go: handshake bounded by
    // constant.TCPTimeout (15s).
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        handshake_inner(stream, params, host, port, udp),
    )
    .await
    .map_err(|_| msg("CNS handshake timeout"))?
}

async fn handshake_inner(
    mut stream: BoxStream,
    params: &CnsParams,
    host: &str,
    port: u16,
    udp: bool,
) -> Result<BoxStream, CoreError> {
    if host.is_empty() || port == 0 {
        return Err(msg("invalid CNS destination"));
    }
    let (key, flag) = defaults(&params.key, &params.flag)?;
    let request = request_header(
        &params.server,
        &target_string(host, port),
        &key,
        &params.password,
        &flag,
        &params.headers,
        udp,
    )?;
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| msg(format!("write CNS handshake: {e}")))?;
    // Read response head up to CRLFCRLF (32KiB cap, handshake.go).
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| msg(format!("read CNS handshake: {e}")))?;
        if n == 0 {
            return Err(msg("read CNS handshake: unexpected EOF"));
        }
        head.push(byte[0]);
        if head.len() > 32 * 1024 {
            return Err(msg("CNS handshake too large"));
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head);
    let status_line = head_text.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(msg(format!("CNS handshake rejected: {status_line}")));
    }
    Ok(stream)
}

/// transport/cns/tcp.go CnsConn.
struct CnsStream {
    inner: BoxStream,
    password: Vec<u8>,
    read_sub: usize,
    write_sub: usize,
}

impl AsyncRead for CnsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let filled_before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let password = self.password.clone();
                let sub = self.read_sub;
                let filled = &mut buf.filled_mut()[filled_before..];
                self.read_sub = xorcrypt(filled, &password, sub);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for CnsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut data = buf.to_vec();
        let next_sub = xorcrypt(&mut data, &self.password.clone(), self.write_sub);
        match Pin::new(&mut self.inner).poll_write(cx, &data) {
            Poll::Ready(Ok(n)) if n == data.len() => {
                self.write_sub = next_sub;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Ok(_)) => {
                // Partial encrypted write corrupts the cipher
                // position; upstream closes the conn.
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "cns: partial write",
                )))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn cns_dial(
    stream: BoxStream,
    params: &CnsParams,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let stream = handshake(stream, params, &target.host, target.port, false).await?;
    Ok(Box::pin(CnsStream {
        inner: stream,
        password: params.password.as_bytes().to_vec(),
        read_sub: 0,
        write_sub: 0,
    }))
}

/// transport/cns/udp.go OverTCPPacketConn. Destination must already
/// be resolved to an IP by the caller (outbound.go resolve()).
pub struct CnsPacket {
    read: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    write: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    password: Vec<u8>,
    read_sub: tokio::sync::Mutex<usize>,
    write_sub: tokio::sync::Mutex<usize>,
}

impl CnsPacket {
    async fn read_decrypt(
        &self,
        read: &mut tokio::io::ReadHalf<BoxStream>,
        buf: &mut [u8],
    ) -> Result<(), CoreError> {
        read.read_exact(buf).await?;
        let mut sub = self.read_sub.lock().await;
        *sub = xorcrypt(buf, &self.password, *sub);
        Ok(())
    }
}

impl adapter::PacketConnection for CnsPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let ip: IpAddr = dst
                .host
                .parse()
                .map_err(|_| msg("invalid CNS UDP destination IP"))?;
            let (atyp, ip_bytes): (u8, Vec<u8>) = match ip {
                IpAddr::V4(v4) => (1, v4.octets().to_vec()),
                IpAddr::V6(v6) => (3, v6.octets().to_vec()),
            };
            let header_len = 6 + ip_bytes.len() + 2;
            let frame_len = header_len + payload.len();
            if frame_len - 2 > 0xffff {
                return Err(msg(format!("CNS UDP packet too large: {}", payload.len())));
            }
            let mut frame = vec![0u8; frame_len];
            frame[..2].copy_from_slice(&((frame_len - 2) as u16).to_le_bytes());
            frame[5] = atyp;
            frame[6..6 + ip_bytes.len()].copy_from_slice(&ip_bytes);
            let port_offset = 6 + ip_bytes.len();
            frame[port_offset..port_offset + 2].copy_from_slice(&dst.port.to_be_bytes());
            frame[header_len..].copy_from_slice(payload);
            let mut write = self.write.lock().await;
            let mut sub = self.write_sub.lock().await;
            let next_sub = xorcrypt(&mut frame, &self.password, *sub);
            write.write_all(&frame).await?;
            *sub = next_sub;
            Ok(())
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            let mut read = self.read.lock().await;
            let mut length = [0u8; 2];
            self.read_decrypt(&mut read, &mut length).await?;
            let body_len = u16::from_le_bytes(length) as usize;
            if body_len < 10 {
                return Err(msg(format!("invalid CNS UDP frame length: {body_len}")));
            }
            let mut body = vec![0u8; body_len];
            self.read_decrypt(&mut read, &mut body).await?;
            if body[0] != 0 || body[1] != 0 || body[2] != 0 {
                return Err(msg("invalid CNS UDP frame prefix"));
            }
            let (ip, port, payload) = match body[3] {
                1 => {
                    if body.len() < 10 {
                        return Err(msg("short CNS IPv4 UDP frame"));
                    }
                    (
                        IpAddr::from(<[u8; 4]>::try_from(&body[4..8]).unwrap()),
                        u16::from_be_bytes([body[8], body[9]]),
                        body[10..].to_vec(),
                    )
                }
                3 => {
                    if body.len() < 22 {
                        return Err(msg("short CNS IPv6 UDP frame"));
                    }
                    (
                        IpAddr::from(<[u8; 16]>::try_from(&body[4..20]).unwrap()),
                        u16::from_be_bytes([body[20], body[21]]),
                        body[22..].to_vec(),
                    )
                }
                other => return Err(msg(format!("unsupported CNS UDP address type: {other}"))),
            };
            Ok((UdpAddr::new(ip.to_string(), port), payload))
        })
    }
}

pub async fn cns_listen_packet(
    stream: BoxStream,
    params: &CnsParams,
    dst: &UdpAddr,
) -> Result<Arc<dyn adapter::PacketConnection>, CoreError> {
    let stream = handshake(stream, params, &dst.host, dst.port, true).await?;
    let (read, write) = tokio::io::split(stream);
    Ok(Arc::new(CnsPacket {
        read: tokio::sync::Mutex::new(read),
        write: tokio::sync::Mutex::new(write),
        password: params.password.as_bytes().to_vec(),
        read_sub: tokio::sync::Mutex::new(0),
        write_sub: tokio::sync::Mutex::new(0),
    }))
}
/// transport/cns/enc.go DecryptHost (server side).
pub fn decrypt_host(value: &str, password: &str) -> Option<String> {
    if password.is_empty() {
        return Some(value.to_string());
    }
    let mut data = common::base64_decode_strict(value)?;
    xorcrypt(&mut data, password.as_bytes(), 0);
    if data.last() == Some(&0) {
        data.pop();
    }
    String::from_utf8(data).ok()
}

/// Wrap an accepted stream in the CNS XOR layer (server side).
pub fn cns_wrap(stream: BoxStream, password: &str) -> BoxStream {
    Box::pin(CnsStream {
        inner: stream,
        password: password.as_bytes().to_vec(),
        read_sub: 0,
        write_sub: 0,
    })
}

/// Packet conn over an accepted UDP-flag stream (server side).
pub fn cns_packet(stream: BoxStream, password: &str) -> Arc<CnsPacket> {
    let (read, write) = tokio::io::split(stream);
    Arc::new(CnsPacket {
        read: tokio::sync::Mutex::new(read),
        write: tokio::sync::Mutex::new(write),
        password: password.as_bytes().to_vec(),
        read_sub: tokio::sync::Mutex::new(0),
        write_sub: tokio::sync::Mutex::new(0),
    })
}
#[cfg(test)]
mod send_assert {
    fn assert_send_sync<T: Send + Sync>() {}
    #[test]
    fn send_sync() {
        assert_send_sync::<super::CnsPacket>();
    }
}
