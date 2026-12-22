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

use super::server::{prefixed, relay_routed, relay_routed_full, target_of};
use adapter::{DialContext, NatBehavior, ReplySink, RouteDecision};
use common::{msg, socks_udp_decode, socks_udp_encode, BoxStream, CoreError, Target};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Mixed inbound: first byte 0x04 = SOCKS4/4a, 0x05 =
/// SOCKS5, otherwise HTTP (`protocol/mixed/inbound.go`
/// dispatches on the SOCKS version byte; D-01).
#[allow(clippy::too_many_arguments)]
pub async fn handle_mixed(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    inbound_tag: &str,
    users: &[option::User],
    udp_timeout: std::time::Duration,
    source: SocketAddr,
    local: SocketAddr,
    domain_resolver: Option<&option::DomainResolver>,
    listen_dialer: &common::DialerOptions,
) -> Result<(), CoreError> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    let stream = prefixed(first.to_vec(), stream);
    if first[0] == 0x04 {
        handle_socks4(engine, stream, inbound_tag, source, domain_resolver).await
    } else if first[0] == 0x05 {
        handle_socks5(
            engine,
            stream,
            inbound_tag,
            users,
            udp_timeout,
            source,
            local,
            domain_resolver,
            listen_dialer,
        )
        .await
    } else {
        handle_http(engine, stream, inbound_tag, users, source, domain_resolver).await
    }
}

/// Socks inbound (`protocol/socks/inbound.go`): SOCKS4/4a/5.
/// SOCKS4 is accepted by official sing (handshake.go); we
/// implement 4/4a connect as well.
#[allow(clippy::too_many_arguments)]
pub async fn handle_socks(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    inbound_tag: &str,
    users: &[option::User],
    udp_timeout: std::time::Duration,
    source: SocketAddr,
    local: SocketAddr,
    domain_resolver: Option<&option::DomainResolver>,
    listen_dialer: &common::DialerOptions,
) -> Result<(), CoreError> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    let stream = prefixed(first.to_vec(), stream);
    if first[0] == 0x04 {
        handle_socks4(engine, stream, inbound_tag, source, domain_resolver).await
    } else {
        handle_socks5(
            engine,
            stream,
            inbound_tag,
            users,
            udp_timeout,
            source,
            local,
            domain_resolver,
            listen_dialer,
        )
        .await
    }
}

async fn handle_socks4(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    inbound_tag: &str,
    source: SocketAddr,
    domain_resolver: Option<&option::DomainResolver>,
) -> Result<(), CoreError> {
    let mut head = [0u8; 8];
    stream.read_exact(&mut head).await?;
    if head[1] != 0x01 {
        stream.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await?;
        return Err(msg("socks4 inbound: only CONNECT"));
    }
    let port = u16::from_be_bytes([head[2], head[3]]);
    // userid null-terminated, then optional 4a domain.
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        if byte[0] == 0 {
            break;
        }
    }
    let host = if head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] != 0 {
        let mut name = Vec::new();
        loop {
            stream.read_exact(&mut byte).await?;
            if byte[0] == 0 {
                break;
            }
            name.push(byte[0]);
        }
        String::from_utf8_lossy(&name).into_owned()
    } else {
        std::net::Ipv4Addr::new(head[4], head[5], head[6], head[7]).to_string()
    };
    let mut target = target_of(inbound_tag, host, port, "tcp", Some(source), None);
    set_domain_resolver(&mut target, domain_resolver);
    relay_routed(engine, stream, target, Vec::new(), |mut s| async move {
        s.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
        Ok(s)
    })
    .await
}

/// HTTP inbound (`protocol/http/inbound.go`).
pub async fn handle_http_inbound(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    inbound_tag: &str,
    users: &[option::User],
    source: SocketAddr,
    domain_resolver: Option<&option::DomainResolver>,
) -> Result<(), CoreError> {
    handle_http(engine, stream, inbound_tag, users, source, domain_resolver).await
}

fn set_domain_resolver(target: &mut Target, resolver: Option<&option::DomainResolver>) {
    if let Some(resolver) = resolver {
        target.meta.domain_resolver = Some((resolver.server.clone(), resolver.strategy.clone()));
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    inbound_tag: &str,
    users: &[option::User],
    udp_timeout: std::time::Duration,
    source: SocketAddr,
    local: SocketAddr,
    domain_resolver: Option<&option::DomainResolver>,
    listen_dialer: &common::DialerOptions,
) -> Result<(), CoreError> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(msg("socks5 inbound: bad version"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    let mut auth_user: Option<String> = None;
    if users.is_empty() {
        // D-13: only select no-auth when the client offered it.
        if !methods.contains(&0x00) {
            stream.write_all(&[0x05, 0xFF]).await?;
            return Err(msg("socks5 inbound: no acceptable auth method"));
        }
        stream.write_all(&[0x05, 0x00]).await?;
    } else {
        if !methods.contains(&0x02) {
            stream.write_all(&[0x05, 0xFF]).await?;
            return Err(msg("socks5 inbound: auth required"));
        }
        stream.write_all(&[0x05, 0x02]).await?;
        let mut auth_head = [0u8; 2];
        stream.read_exact(&mut auth_head).await?;
        if auth_head[0] != 0x01 {
            return Err(msg("socks5 inbound: bad auth version"));
        }
        let mut user = vec![0u8; auth_head[1] as usize];
        stream.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pass).await?;
        let matched = users.iter().find(|u| {
            u.username.as_bytes() == user.as_slice() && u.password.as_bytes() == pass.as_slice()
        });
        stream
            .write_all(&[0x01, if matched.is_some() { 0 } else { 1 }])
            .await?;
        let Some(matched) = matched else {
            return Err(msg("socks5 inbound: auth failed"));
        };
        auth_user = (!matched.username.is_empty()).then(|| matched.username.clone());
    }
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[2] != 0x00 {
        return Err(msg("socks5 inbound: bad request version/reserved"));
    }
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
        return handle_socks5_udp_associate(
            engine,
            stream,
            inbound_tag,
            udp_timeout,
            local,
            listen_dialer,
            auth_user,
        )
        .await;
    }
    let mut target = target_of(
        inbound_tag,
        host,
        u16::from_be_bytes(port),
        "tcp",
        Some(source),
        auth_user,
    );
    set_domain_resolver(&mut target, domain_resolver);
    relay_routed_full(
        engine,
        stream,
        target,
        Vec::new(),
        |mut s| async move {
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Ok(s)
        },
        |mut s| async move {
            let _ = s
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Ok(s)
        },
    )
    .await
}

/// SOCKS5 UDP ASSOCIATE relay (sing protocol/socks/handshake.go
/// serverHandleUDP + protocol/socks/packet.go datagram headers).
/// The relay socket is bound on the TCP local address with an
/// ephemeral port; only the first client's source is accepted;
/// the association ends when the TCP control connection closes,
/// or when no first packet arrives within `udp_timeout`.
#[allow(clippy::too_many_arguments)]
async fn handle_socks5_udp_associate(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    inbound_tag: &str,
    udp_timeout: std::time::Duration,
    local: SocketAddr,
    listen_dialer: &common::DialerOptions,
    auth_user: Option<String>,
) -> Result<(), CoreError> {
    // The relay socket is a listen socket: inbound listen
    // options (netns/bind/mark) apply, like the TCP listener.
    let socket =
        Arc::new(net::bind_udp_listener(SocketAddr::new(local.ip(), 0), listen_dialer).await?);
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

    let disable_gso = net::udp_gso_disabled(listen_dialer.udp_gso);
    let relay = {
        let engine = engine.clone();
        let socket = socket.clone();
        let inbound_tag = inbound_tag.to_string();
        runtime::spawn_scoped(async move {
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
                let Ok(first) = socks_udp_decode(&buf[..n]) else {
                    continue;
                };
                // Batch-drain already-queued datagrams from
                // the same client (packetConnectionCopy
                // batch): one session send_batch (sendmmsg /
                // UDP_SEGMENT on direct) instead of a send
                // per packet. No waiting: try_recv only.
                let mut packets = vec![first];
                let mut drain_buf = vec![0u8; 65_536];
                while packets.len() < 64 {
                    match socket.try_recv_from(&mut drain_buf) {
                        Ok((n, drain_src)) if drain_src == src => {
                            if let Ok(packet) = socks_udp_decode(&drain_buf[..n]) {
                                packets.push(packet);
                            }
                        }
                        _ => break,
                    }
                }
                let mut failed = false;
                let mut batch: Vec<(common::UdpAddr, Vec<u8>)> = Vec::new();
                for (dst, payload) in packets {
                    let target = Target {
                        host: dst.host.clone(),
                        port: dst.port,
                        network: "udp".into(),
                        inbound: inbound_tag.clone(),
                        meta: common::TargetMeta {
                            user: auth_user.clone(),
                            auth_user: auth_user.clone(),
                            ..Default::default()
                        },
                    };
                    // hijack-dns over UDP: answer from the DNS layer.
                    if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
                        match engine.dns_exchange_raw(&payload, &inbound_tag).await {
                            Ok(response) => {
                                let packet = socks_udp_encode(&dst, &response);
                                let _ = socket.send_to(&packet, src).await;
                            }
                            Err(error) => {
                                adapter::record_dns_hijack_failed();
                                engine.log(
                                    common::LogLevel::Warn,
                                    format!("dns hijack exchange failed in {inbound_tag}: {error}"),
                                );
                                let servfail = crate::inbound::tun::dns_servfail(&payload);
                                if !servfail.is_empty() {
                                    let packet = socks_udp_encode(&dst, &servfail);
                                    let _ = socket.send_to(&packet, src).await;
                                }
                            }
                        }
                    } else {
                        batch.push((dst, payload));
                    }
                }
                if !batch.is_empty() {
                    let result = engine
                        .udp_forward_batch_with_user(
                            &inbound_tag,
                            (src.ip(), src.port()),
                            &batch,
                            udp_timeout,
                            NatBehavior::EndpointIndependent,
                            NatBehavior::EndpointIndependent,
                            0,
                            ReplySink::Socks {
                                socket: socket.clone(),
                                client: src,
                                disable_gso,
                            },
                            auth_user.as_deref(),
                        )
                        .await;
                    failed = result.is_err();
                }
                if failed {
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
    mut stream: BoxStream,
    inbound_tag: &str,
    users: &[option::User],
    source: SocketAddr,
    domain_resolver: Option<&option::DomainResolver>,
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
    let mut auth_user: Option<String> = None;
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
            match users
                .iter()
                .find(|u| decoded == format!("{}:{}", u.username, u.password).as_bytes())
            {
                Some(matched) => {
                    auth_user = (!matched.username.is_empty()).then(|| matched.username.clone());
                    true
                }
                None => false,
            }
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
    let mut target = target_of(inbound_tag, host, port, "tcp", Some(source), auth_user);
    set_domain_resolver(&mut target, domain_resolver);
    let mut prefix = leftover;
    if buf.len() > head_end {
        prefix.extend_from_slice(&buf[head_end..]);
    }
    let connect = method.eq_ignore_ascii_case("CONNECT");
    relay_routed_full(
        engine,
        stream,
        target,
        prefix,
        move |mut s| async move {
            if connect {
                s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
            }
            Ok(s)
        },
        move |mut s| async move {
            if connect {
                let _ = s
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
            Ok(s)
        },
    )
    .await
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
