//! sing-box runtime core: outbound graph, route evaluation, mixed inbound.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Mixed inbound dispatch (SOCKS/HTTP on one port): `protocol/mixed/inbound.go`.
//! - Socks outbound handshake: `protocol/socks/outbound.go`.
//! - Selector default/selection semantics: `protocol/group/selector.go`.
//! - URLTest health checking: see `urltest.rs`
//!   (`common/urltest/urltest.go`, `protocol/group/urltest.go`).
//! - Route rule matching order (first match wins, then final, then first
//!   outbound): `route/route.go`, `route/rule/`.
//! - Block outbound rejects dialing: `protocol/block/outbound.go`.
//!
//! DNS layer: see `dns.rs`. Provider injection (SBR extension): see
//! `provider.rs`. TUN inbound: see `tun.rs`. UDP data plane
//! (packet connections, NAT/session table, SOCKS5 UDP ASSOCIATE):
//! see `udp.rs`. Deviations (explicit, until ported): loadbalance
//! is round-robin only.

use adapter::{DialContext, NatBehavior, ReplySink, RouteDecision};
use common::{msg, socks_udp_decode, socks_udp_encode, CoreError, Target};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Mixed inbound: first byte 0x05 = SOCKS5, otherwise HTTP
/// (`protocol/mixed/inbound.go`).
pub async fn handle_mixed(
    engine: Arc<dyn DialContext>,
    stream: TcpStream,
    inbound_tag: &str,
    users: &[option::User],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let mut first = [0u8; 1];
    stream.peek(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5(engine, stream, inbound_tag, users, udp_timeout).await
    } else {
        handle_http(engine, stream, inbound_tag, users).await
    }
}

async fn handle_socks5(
    engine: Arc<dyn DialContext>,
    mut stream: TcpStream,
    inbound_tag: &str,
    users: &[option::User],
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(msg("socks5 inbound: bad version"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    if users.is_empty() {
        stream.write_all(&[0x05, 0x00]).await?;
    } else {
        if !methods.contains(&0x02) {
            stream.write_all(&[0x05, 0xFF]).await?;
            return Err(msg("socks5 inbound: auth required"));
        }
        stream.write_all(&[0x05, 0x02]).await?;
        let mut auth_head = [0u8; 2];
        stream.read_exact(&mut auth_head).await?;
        let mut user = vec![0u8; auth_head[1] as usize];
        stream.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pass).await?;
        let ok = users.iter().any(|u| {
            u.username.as_bytes() == user.as_slice() && u.password.as_bytes() == pass.as_slice()
        });
        stream.write_all(&[0x01, if ok { 0 } else { 1 }]).await?;
        if !ok {
            return Err(msg("socks5 inbound: auth failed"));
        }
    }
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[1] != 0x01 && req[1] != 0x03 {
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Err(msg("socks5 inbound: only CONNECT/UDP ASSOCIATE supported"));
    }
    let command = req[1];
    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Err(msg("socks5 inbound: bad address type")),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    if command == 0x03 {
        // UDP ASSOCIATE (sing protocol/socks/handshake.go): listen
        // on the TCP connection's local address, port 0, and relay
        // until the control connection closes or the first packet
        // misses the udp timeout.
        return handle_socks5_udp_associate(engine, stream, inbound_tag, udp_timeout).await;
    }
    let target = Target {
        host,
        port: u16::from_be_bytes(port),
        network: "tcp".into(),
        inbound: inbound_tag.to_string(),
        meta: common::TargetMeta {
            source_ip: stream.peer_addr().ok().map(|a| a.ip()),
            source_port: stream.peer_addr().ok().map(|a| a.port()),
            ..Default::default()
        },
    };
    if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return engine
            .handle_hijack_dns(Box::pin(stream), inbound_tag)
            .await;
    }
    // SBR deep processing hook (route/sbr_httpdebug.go): MitM /
    // rewrite / scripts may consume the routed connection. Only
    // then is success replied before dialing; otherwise the
    // dial result decides the reply code (official behavior).
    if engine.processing_wants(&target) {
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let (mut stream, prefix) = match engine.handle_tcp(stream, &target, Vec::new()).await? {
            None => return Ok(()),
            Some(pair) => pair,
        };
        let mut upstream = engine.dial(&target).await?;
        if !prefix.is_empty() {
            upstream.write_all(&prefix).await?;
        }
        tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
        return Ok(());
    }
    match engine.dial(&target).await {
        Ok(mut upstream) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            Ok(())
        }
        Err(error) => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(error)
        }
    }
}

/// SOCKS5 UDP ASSOCIATE relay (sing protocol/socks/handshake.go
/// serverHandleUDP + protocol/socks/packet.go datagram headers).
/// The relay socket is bound on the TCP local address with an
/// ephemeral port; only the first client's source is accepted;
/// the association ends when the TCP control connection closes,
/// or when no first packet arrives within `udp_timeout`.
async fn handle_socks5_udp_associate(
    engine: Arc<dyn DialContext>,
    mut stream: TcpStream,
    inbound_tag: &str,
    udp_timeout: std::time::Duration,
) -> Result<(), CoreError> {
    let local = stream.local_addr()?;
    let socket = Arc::new(UdpSocket::bind((local.ip(), 0)).await?);
    let bound = socket.local_addr()?;
    // Reply with the relay bind address (unspecified listen IPs
    // are reported as-is; clients on the same host substitute the
    // TCP peer address, as upstream does).
    let mut reply = vec![0x05, 0x00, 0x00];
    match bound.ip() {
        IpAddr::V4(ip) => {
            reply.push(0x01);
            reply.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            reply.push(0x04);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    stream.write_all(&reply).await?;

    let relay = {
        let engine = engine.clone();
        let socket = socket.clone();
        let inbound_tag = inbound_tag.to_string();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            let mut client: Option<std::net::SocketAddr> = None;
            loop {
                let recv = socket.recv_from(&mut buf);
                let (n, src) = if client.is_none() {
                    match tokio::time::timeout(udp_timeout, recv).await {
                        Ok(Ok(pair)) => pair,
                        _ => return,
                    }
                } else {
                    match recv.await {
                        Ok(pair) => pair,
                        Err(_) => return,
                    }
                };
                match client {
                    None => client = Some(src),
                    Some(expected) if expected != src => continue,
                    _ => {}
                }
                let Ok((dst, payload)) = socks_udp_decode(&buf[..n]) else {
                    continue;
                };
                let target = Target {
                    host: dst.host.clone(),
                    port: dst.port,
                    network: "udp".into(),
                    inbound: inbound_tag.clone(),
                    meta: Default::default(),
                };
                // hijack-dns over UDP: answer from the DNS layer.
                if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
                    if let Ok(response) = engine.dns_exchange_raw(&payload, &inbound_tag).await {
                        let packet = socks_udp_encode(&dst, &response);
                        let _ = socket.send_to(&packet, src).await;
                    }
                    continue;
                }
                let sink_socket = socket.clone();
                let result = engine
                    .udp_forward(
                        &inbound_tag,
                        (src.ip(), src.port()),
                        &dst,
                        &payload,
                        udp_timeout,
                        NatBehavior::EndpointIndependent,
                        NatBehavior::EndpointIndependent,
                        0,
                        ReplySink::Socks {
                            socket: sink_socket,
                            client: src,
                        },
                    )
                    .await;
                if result.is_err() {
                    // Rejected/failed session: end the association
                    // so the client sees the failure instead of
                    // hanging (route reject semantics).
                    return;
                }
            }
        })
    };
    // Hold until the control connection closes.
    let mut sink = [0u8; 64];
    loop {
        match stream.read(&mut sink).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    relay.abort();
    Ok(())
}

async fn handle_http(
    engine: Arc<dyn DialContext>,
    mut stream: TcpStream,
    inbound_tag: &str,
    users: &[option::User],
) -> Result<(), CoreError> {
    // Read request head (until CRLFCRLF), bounded.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(msg("http inbound: empty request"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(msg("http inbound: head too large"));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines
        .next()
        .ok_or_else(|| msg("http inbound: no request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if !users.is_empty() {
        let ok = lines.any(|line| {
            let Some((name, value)) = line.split_once(':') else {
                return false;
            };
            if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
                return false;
            }
            let Some(b64) = value.trim().strip_prefix("Basic ") else {
                return false;
            };
            let decoded = base64_decode(b64.trim());
            users
                .iter()
                .any(|u| decoded == format!("{}:{}", u.username, u.password).as_bytes())
        });
        if !ok {
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Err(msg("http inbound: auth required"));
        }
    }
    let (host, port, leftover) = if method.eq_ignore_ascii_case("CONNECT") {
        let (h, p) = split_host_port(uri, 443);
        (h, p, Vec::new())
    } else {
        // absolute-form: http://host[:port]/path -> origin-form rewrite
        let rest = uri
            .strip_prefix("http://")
            .ok_or_else(|| msg("http inbound: expected absolute-form or CONNECT"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (h, p) = split_host_port(authority, 80);
        let mut rewritten = format!("{method} {path} HTTP/1.1\r\n");
        for line in head.lines().skip(1) {
            if line.to_ascii_lowercase().starts_with("proxy-") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");
        (h, p, rewritten.into_bytes())
    };
    let target = Target {
        host,
        port,
        network: "tcp".into(),
        inbound: inbound_tag.to_string(),
        meta: common::TargetMeta {
            source_ip: stream.peer_addr().ok().map(|a| a.ip()),
            source_port: stream.peer_addr().ok().map(|a| a.port()),
            ..Default::default()
        },
    };
    if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
        if method.eq_ignore_ascii_case("CONNECT") {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
        }
        return engine
            .handle_hijack_dns(Box::pin(stream), inbound_tag)
            .await;
    }
    let mut prefix = leftover;
    if buf.len() > head_end {
        prefix.extend_from_slice(&buf[head_end..]);
    }
    // SBR deep processing hook (route/sbr_httpdebug.go).
    if engine.processing_wants(&target) {
        if method.eq_ignore_ascii_case("CONNECT") {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
        }
        let (mut stream, prefix) = match engine.handle_tcp(stream, &target, prefix).await? {
            None => return Ok(()),
            Some(pair) => pair,
        };
        let mut upstream = engine.dial(&target).await?;
        if !prefix.is_empty() {
            upstream.write_all(&prefix).await?;
        }
        tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
        return Ok(());
    }
    match engine.dial(&target).await {
        Ok(mut upstream) => {
            if method.eq_ignore_ascii_case("CONNECT") {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
            }
            if !prefix.is_empty() {
                upstream.write_all(&prefix).await?;
            }
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            Ok(())
        }
        Err(error) => {
            if method.eq_ignore_ascii_case("CONNECT") {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
            Err(error)
        }
    }
}

pub(crate) fn split_host_port(s: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match s.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
            (host.to_string(), port.parse().unwrap_or(default_port))
        }
        _ => (s.to_string(), default_port),
    }
}

fn base64_decode(s: &str) -> Vec<u8> {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let Some(v) = TABLE.iter().position(|&t| t == c) else {
            return Vec::new();
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}
