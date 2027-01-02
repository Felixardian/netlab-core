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

use super::relay::relay_with_failure;
use super::server::{basic_auth_user, prefixed, relay_routed_full, target_of};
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
    users: &[common::User],
    udp_timeout: std::time::Duration,
    source: SocketAddr,
    local: SocketAddr,
    domain_resolver: Option<&common::DomainResolver>,
    listen_dialer: &common::DialerOptions,
) -> Result<(), CoreError> {
    let mut page = vec![0; 4096];
    let n = stream.read(&mut page).await?;
    if n == 0 {
        common::stream::reset_tcp_on_drop(&stream);
        return Err(msg("empty handshake"));
    }
    page.truncate(n);
    let first = page[0];
    let stream = prefixed(page, stream);
    if first == 0x04 {
        handle_socks4(engine, stream, inbound_tag, users, source, domain_resolver).await
    } else if first == 0x05 {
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
        handle_http(
            engine,
            stream,
            inbound_tag,
            users,
            source,
            domain_resolver,
            n,
        )
        .await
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
    users: &[common::User],
    udp_timeout: std::time::Duration,
    source: SocketAddr,
    local: SocketAddr,
    domain_resolver: Option<&common::DomainResolver>,
    listen_dialer: &common::DialerOptions,
) -> Result<(), CoreError> {
    let mut page = vec![0; 4096];
    let n = stream.read(&mut page).await?;
    if n == 0 {
        common::stream::reset_tcp_on_drop(&stream);
        return Err(msg("empty handshake"));
    }
    page.truncate(n);
    let first = page[0];
    let stream = prefixed(page, stream);
    if first == 0x04 {
        handle_socks4(engine, stream, inbound_tag, users, source, domain_resolver).await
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

// sing/protocol/socks/socks4/protocol.go: the length excludes the NUL.
// Reject the 256th non-NUL octet without waiting for more input.
async fn socks4_field(stream: &mut BoxStream) -> Result<Vec<u8>, CoreError> {
    let mut field = Vec::new();
    loop {
        match stream.read_u8().await? {
            0 => return Ok(field),
            _ if field.len() == 255 => return Err(msg("socks4 inbound: field too long")),
            byte => field.push(byte),
        }
    }
}

// WriteResponse serializes the zero port but no IPv4 bytes for an unset
// Destination. A pre-routing rejection resets TCP, a lazy dial failure does not.
const SOCKS4_REJECT: &[u8] = &[0, 0x5b, 0, 0];

async fn read_socks4_request(
    stream: &mut BoxStream,
    users: &[common::User],
) -> Result<(String, u16, Option<String>), CoreError> {
    let mut head = [0; 8];
    stream.read_exact(&mut head).await?;
    let user = socks4_field(stream).await?;
    let host = if head[4..7] == [0, 0, 0] && head[7] != 0 {
        String::from_utf8(socks4_field(stream).await?)
            .map_err(|_| msg("socks4 inbound: invalid hostname"))?
    } else {
        std::net::Ipv4Addr::new(head[4], head[5], head[6], head[7]).to_string()
    };
    let matched = users
        .iter()
        .find(|u| u.username.as_bytes() == user && u.password.is_empty());
    if head[1] != 1 || (!users.is_empty() && matched.is_none()) {
        stream.write_all(SOCKS4_REJECT).await?;
        return Err(msg(
            "socks4 inbound: unsupported command or authentication failed",
        ));
    }
    Ok((
        host,
        u16::from_be_bytes([head[2], head[3]]),
        matched.map(|u| u.username.clone()),
    ))
}

async fn handle_socks4(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    inbound_tag: &str,
    users: &[common::User],
    source: SocketAddr,
    domain_resolver: Option<&common::DomainResolver>,
) -> Result<(), CoreError> {
    let (host, port, user) = read_socks4_request(&mut stream, users)
        .await
        .inspect_err(|_| common::stream::reset_tcp_on_drop(&stream))?;
    let mut target = target_of(inbound_tag, host, port, "tcp", Some(source), user);
    set_domain_resolver(&mut target, domain_resolver);
    relay_routed_full(
        engine,
        stream,
        target,
        Vec::new(),
        |mut s| async move {
            s.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
            Ok(s)
        },
        |mut s| async move {
            s.write_all(SOCKS4_REJECT).await?;
            Ok(s)
        },
    )
    .await
}

/// HTTP/2 detection uses the first buffered page. Only those bytes
/// are outside the per-request socket budget (transport/http/reader.go).
pub async fn handle_http_versions(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    tag: &str,
    users: &[common::User],
    source: SocketAddr,
    resolver: Option<&common::DomainResolver>,
    options: &common::QuicOptions,
) -> Result<(), CoreError> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut page = vec![0; 4096];
    let mut n = 0;
    while n < 3 || (page[..3] == PREFACE[..3] && n < PREFACE.len()) {
        let count = stream.read(&mut page[n..]).await?;
        if count == 0 {
            return Err(msg("http: incomplete preface"));
        }
        n += count;
    }
    page.truncate(n);
    let h2 = page.starts_with(PREFACE);
    let stream = prefixed(page, stream);
    if h2 {
        super::http::handle_http_h2_options(engine, stream, tag, source, users, options).await
    } else {
        handle_http(engine, stream, tag, users, source, resolver, n).await
    }
}

/// HTTP inbound (`protocol/http/inbound.go`).
pub async fn handle_http_inbound(
    engine: Arc<dyn DialContext>,
    stream: BoxStream,
    inbound_tag: &str,
    users: &[common::User],
    source: SocketAddr,
    domain_resolver: Option<&common::DomainResolver>,
) -> Result<(), CoreError> {
    handle_http(
        engine,
        stream,
        inbound_tag,
        users,
        source,
        domain_resolver,
        0,
    )
    .await
}

fn set_domain_resolver(target: &mut Target, resolver: Option<&common::DomainResolver>) {
    if let Some(resolver) = resolver {
        target.meta.domain_resolver = Some((resolver.server.clone(), resolver.strategy.clone()));
    }
}

// sing protocol/socks/socks5/protocol.go ReplyCodeForError. A proxy
// refusal is a protocol error, distinct from a refused TCP connect.
fn socks5_failure(error: &CoreError) -> u8 {
    use std::io::ErrorKind;
    let CoreError::Io(io) = error else { return 1 };
    match io.kind() {
        ErrorKind::NetworkUnreachable => 3,
        ErrorKind::HostUnreachable => 4,
        ErrorKind::ConnectionRefused => 5,
        ErrorKind::PermissionDenied
            if io.raw_os_error().is_none() || io.raw_os_error() == Some(libc::EPERM) =>
        {
            2
        }
        _ => 1,
    }
}

async fn read_socks5_request(
    stream: &mut BoxStream,
    users: &[common::User],
) -> Result<(u8, String, [u8; 2], Option<String>), CoreError> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(msg("socks5 inbound: bad version"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    let mut auth_user: Option<String> = None;
    if users.is_empty() {
        // sing/protocol/socks/handshake.go selects 0 unconditionally
        // when the listener has no authenticator.
        stream.write_all(&[0x05, 0x00]).await?;
    } else {
        if !methods.contains(&0x02) {
            stream.write_all(&[0x05, 0xFF]).await?;
            return Err(msg("socks5 inbound: auth required"));
        }
        stream.write_all(&[0x05, 0x02]).await?;
        if stream.read_u8().await? != 0x01 {
            return Err(msg("socks5 inbound: bad auth version"));
        }
        let mut user = vec![0u8; stream.read_u8().await? as usize];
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
    // ReadRequest validates the version immediately and consumes the
    // entire address (including port) before dispatching the command.
    if stream.read_u8().await? != 5 {
        return Err(msg("socks5 inbound: bad request version"));
    }
    let command = stream.read_u8().await?;
    let _reserved = stream.read_u8().await?;
    let host = match stream.read_u8().await? {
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
    if !matches!(command, 1 | 3) {
        stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(msg("socks5 inbound: only CONNECT/UDP ASSOCIATE supported"));
    }
    Ok((command, host, port, auth_user))
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    inbound_tag: &str,
    users: &[common::User],
    udp_timeout: std::time::Duration,
    source: SocketAddr,
    local: SocketAddr,
    domain_resolver: Option<&common::DomainResolver>,
    listen_dialer: &common::DialerOptions,
) -> Result<(), CoreError> {
    // Reset only negotiation errors, before a lazy reply is possible.
    let (command, host, port, auth_user) = read_socks5_request(&mut stream, users)
        .await
        .inspect_err(|_| common::stream::reset_tcp_on_drop(&stream))?;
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
    relay_with_failure(
        engine,
        stream,
        target,
        Vec::new(),
        |mut s| async move {
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Ok(s)
        },
        |mut s, error, sent| {
            let code = socks5_failure(error);
            async move {
                if !sent {
                    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                }
                Ok(s)
            }
        },
    )
    .await
}

/// SOCKS5 UDP ASSOCIATE relay (sing protocol/socks/handshake.go
/// serverHandleUDP + protocol/socks/packet.go datagram headers).
/// The relay socket is bound on the TCP local address with an
/// ephemeral port. The first source identifies the flow, while
/// replies follow the latest sender (sing common/bufio/bind.go);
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
    // The association owns the receive loop. Dropping the control future
    // also drops the loop, including when the inbound is cancelled.
    let relay = {
        let inbound_tag = inbound_tag.to_owned();
        async move {
            // Batch receive (recvmmsg on Linux/Android):
            // one syscall drains already-queued datagrams
            // (packetConnectionCopy batch) into one session
            // send_batch instead of a receive + send per
            // packet. Slots/batch vec reused across loops;
            // no waiting beyond the first datagram.
            let mut recv_batch = net::UdpRecvBatch::new();
            let mut datagrams: Vec<(std::net::SocketAddr, Vec<u8>)> = Vec::new();
            let mut association_src = None;
            let mut expires = tokio::time::Instant::now() + udp_timeout;
            loop {
                datagrams.clear();
                let recv = recv_batch.recv_batch(&socket, 64, &mut datagrams);
                if udp_timeout.is_zero() {
                    if recv.await.is_err() {
                        return;
                    }
                } else if !matches!(tokio::time::timeout_at(expires, recv).await, Ok(Ok(_))) {
                    return;
                }
                // Keep one routing/NAT key across source changes. As in
                // sing common/bufio/bind_wait.go, the last sender in a
                // batch is the return address. Ignore malformed frames.
                let mut reply_to = None;
                let mut packets = Vec::new();
                for (drain_src, data) in datagrams.drain(..) {
                    if let Ok(packet) = socks_udp_decode(&data) {
                        association_src.get_or_insert(drain_src);
                        reply_to = Some(drain_src);
                        packets.push(packet);
                    }
                }
                let (Some(src), Some(client)) = (association_src, reply_to) else {
                    continue;
                };
                expires = tokio::time::Instant::now() + udp_timeout;
                let mut failed = false;
                let mut batch: Vec<(common::UdpAddr, Vec<u8>)> = Vec::new();
                for (dst, payload) in packets {
                    let target = Target {
                        host: dst.host.clone(),
                        port: dst.port,
                        network: "udp".into(),
                        inbound: inbound_tag.clone(),
                        meta: common::TargetMeta {
                            source_ip: Some(src.ip()),
                            source_port: Some(src.port()),
                            user: auth_user.clone(),
                            auth_user: auth_user.clone(),
                            ..Default::default()
                        },
                    };
                    // hijack-dns over UDP: answer from the DNS layer.
                    if matches!(engine.route(&target), Ok(RouteDecision::HijackDns)) {
                        match engine.dns_exchange_for_flow(&payload, &target).await {
                            Ok(response) => {
                                let packet = socks_udp_encode(&dst, &response);
                                let _ = socket.send_to(&packet, client).await;
                            }
                            Err(error) if error.is_dns_no_reply() => {}
                            Err(error) => {
                                adapter::record_dns_hijack_failed();
                                engine.log(
                                    common::LogLevel::Warn,
                                    format!("dns hijack exchange failed in {inbound_tag}: {error}"),
                                );
                                let servfail = common::dns_servfail(&payload);
                                if !servfail.is_empty() {
                                    let packet = socks_udp_encode(&dst, &servfail);
                                    let _ = socket.send_to(&packet, client).await;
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
                                client,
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
        }
    };
    // One read, including an unexpected control byte, ends the association.
    // Conversely, rejection or first-packet timeout closes the control TCP.
    let mut byte = [0];
    tokio::select! {
        _ = stream.read(&mut byte) => {}
        _ = Box::pin(relay) => {}
    }
    Ok(())
}

// transport/http/reader.go: limit socket reads per request. Bytes already
// buffered by Peek or the preceding request do not count towards the limit.
const HTTP_HEAD_LIMIT: usize = 1 << 20;
pub(super) async fn read_http_request(
    stream: &mut BoxStream,
    buffered: usize,
    limit: usize,
) -> std::io::Result<(Vec<u8>, usize)> {
    use std::io::{Error, ErrorKind};
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let budget = buffered + limit;
    let mut line_start = 0;
    loop {
        if buf.len() == budget {
            // net/textproto rejects an incomplete final CRLF as a bad line.
            let kind = if buf.ends_with(b"\n\r") {
                ErrorKind::InvalidData
            } else {
                ErrorKind::FileTooLarge
            };
            return Err(Error::from(kind));
        }
        let size = (budget - buf.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..size]).await?;
        if n == 0 {
            return Err(Error::from(if buf.is_empty() {
                ErrorKind::UnexpectedEof
            } else {
                ErrorKind::InvalidData
            }));
        }
        let old = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        for (idx, &byte) in chunk[..n].iter().enumerate() {
            if byte != b'\n' {
                continue;
            }
            let end = old + idx;
            let line = &buf[line_start..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line_start == 0 {
                if request_line(line).is_none() {
                    return Err(ErrorKind::InvalidData.into());
                }
            } else if line.is_empty() {
                return Ok((buf, end + 1));
            } else if !line.contains(&b':') || line.iter().any(|&b| b == 127 || (b < 32 && b != 9))
            {
                return Err(ErrorKind::InvalidData.into());
            }
            line_start = end + 1;
        }
    }
}

pub(super) fn request_line(line: &[u8]) -> Option<(&str, &str, &str)> {
    let line = std::str::from_utf8(line).ok()?;
    let (method, rest) = line.split_once(' ')?;
    let (uri, version) = rest.split_once(' ')?;
    http::Method::from_bytes(method.as_bytes()).ok()?;
    if uri.is_empty()
        || uri.bytes().any(|b| b <= 32 || b == 127)
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return None;
    }
    if method == "CONNECT" && !uri.starts_with('/') {
        let authority = uri.parse::<http::uri::Authority>().ok()?;
        if uri.contains('@')
            || (uri
                .rsplit_once(':')
                .is_some_and(|(_, p)| !p.contains(']') && !p.is_empty())
                && authority.port_u16().is_none())
        {
            return None;
        }
    } else if uri != "*"
        && !uri.starts_with('/')
        && uri.parse::<http::Uri>().ok()?.scheme().is_none()
    {
        return None;
    }
    Some((method, uri, version))
}

#[derive(Default)]
struct RequestFields<'a> {
    host: Option<&'a str>,
    auth: Option<&'a str>,
    length: Option<&'a str>,
    chunked: bool,
    keep: bool,
}
fn request_fields<'a>(
    lines: impl Iterator<Item = &'a str>,
    version: &str,
) -> Option<RequestFields<'a>> {
    let mut fields = RequestFields {
        keep: version == "HTTP/1.1",
        ..Default::default()
    };
    for line in lines.take_while(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b == b' ' || http::HeaderName::from_bytes(&[b]).is_ok())
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            if fields.host.replace(value).is_some() {
                return None;
            }
        } else if name.eq_ignore_ascii_case("proxy-authorization") {
            fields.auth.get_or_insert(value);
        } else if name.eq_ignore_ascii_case("content-length") {
            if fields.length.replace(value).is_some_and(|old| old != value)
                || !value.bytes().all(|b| b.is_ascii_digit())
                || value.parse::<i64>().is_err()
            {
                return None;
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") && version == "HTTP/1.1" {
            if fields.chunked || !value.eq_ignore_ascii_case("chunked") {
                return None;
            }
            fields.chunked = true;
        } else if name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            for token in value.split(',').map(str::trim) {
                if version == "HTTP/1.1" && token.eq_ignore_ascii_case("close") {
                    fields.keep = false;
                }
                if version == "HTTP/1.0" && token.eq_ignore_ascii_case("keep-alive") {
                    fields.keep = true;
                }
            }
        }
    }
    Some(fields)
}

// transport/http/server_conn.go writeReject: errors from the parser have
// no request and use HTTP/1.1. A parsed HEAD still carries Content-Length.
async fn http_reject(
    stream: &mut BoxStream,
    version: &str,
    status: http::StatusCode,
    head: bool,
    keep: bool,
) -> Result<(), CoreError> {
    let reason = status.canonical_reason().unwrap_or_default();
    let body = if head {
        String::new()
    } else {
        format!("{reason}\n")
    };
    let connection = match (keep, version) {
        (false, _) => "Connection: close\r\n",
        (true, "HTTP/1.0") => "Connection: keep-alive\r\nProxy-Connection: keep-alive\r\n",
        _ => "",
    };
    let challenge = if status == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        "Proxy-Authenticate: Basic realm=\"sing-box\", charset=\"UTF-8\"\r\n"
    } else {
        ""
    };
    let reply=format!("{version} {status}\r\n{connection}Content-Length: {}\r\nContent-Type: text/plain; charset=utf-8\r\n{challenge}\r\n{body}",reason.len()+1);
    stream.write_all(reply.as_bytes()).await?;
    Ok(())
}

async fn handle_http(
    engine: Arc<dyn DialContext>,
    mut stream: BoxStream,
    inbound_tag: &str,
    users: &[common::User],
    source: SocketAddr,
    domain_resolver: Option<&common::DomainResolver>,
    mut buffered: usize,
) -> Result<(), CoreError> {
    use http::StatusCode;
    use std::io::ErrorKind;
    loop {
        // transport/http/server_conn.go sets one deadline per request
        // (not per read), then clears it before the CONNECT handoff.
        let head = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            read_http_request(&mut stream, buffered, HTTP_HEAD_LIMIT),
        )
        .await
        .map_err(|_| msg("http inbound: request timeout"))?;
        let (buf, head_end) = match head {
            Ok(head) => head,
            Err(err) => {
                let status = match err.kind() {
                    ErrorKind::FileTooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                    ErrorKind::InvalidData => StatusCode::BAD_REQUEST,
                    _ => return Err(err.into()),
                };
                http_reject(&mut stream, "HTTP/1.1", status, false, false).await?;
                return Err(err.into());
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]);
        let mut lines = head.lines();
        let (method, uri, version) = request_line(lines.next().unwrap_or_default().as_bytes())
            .ok_or_else(|| msg("http inbound: invalid request line"))?;
        let Some(fields) = request_fields(lines, version) else {
            http_reject(
                &mut stream,
                "HTTP/1.1",
                StatusCode::BAD_REQUEST,
                false,
                false,
            )
            .await?;
            return Err(msg("http inbound: invalid headers"));
        };
        let head_only = method == "HEAD";
        let auth = fields.auth.and_then(|v| basic_auth_user(v, users));
        let connect = method == "CONNECT";
        let missing_target = if connect {
            uri.starts_with(':') || uri.starts_with('/')
        } else {
            !uri.strip_prefix("http://")
                .or_else(|| uri.strip_prefix("ws://"))
                .is_some_and(|s| !s.is_empty() && !s.starts_with('/'))
        };
        let status = if !users.is_empty() && auth.is_none() {
            Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        } else if missing_target {
            Some(StatusCode::BAD_REQUEST)
        } else {
            None
        };
        if let Some(status) = status {
            let keep = fields.keep && !fields.chunked && fields.length.is_none_or(|v| v == "0");
            http_reject(&mut stream, version, status, head_only, keep).await?;
            if !keep {
                return Err(msg("http inbound: request rejected"));
            }
            buffered = buf.len() - head_end;
            stream = prefixed(buf[head_end..].to_vec(), stream);
            continue;
        }
        let auth_user = auth.flatten();
        let (host, port, leftover) = if connect {
            let (h, p) = split_host_port(uri, 443);
            (h, if p == 0 { 443 } else { p }, Vec::new())
        } else {
            let rest = uri
                .split_once("://")
                .ok_or_else(|| msg("http inbound: no authority"))?
                .1;
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            let (h, p) = split_host_port(authority, 80);
            let mut rewritten = format!("{method} {path} HTTP/1.1\r\n");
            for line in head.lines().skip(1).take_while(|line| !line.is_empty()) {
                if !line.to_ascii_lowercase().starts_with("proxy-") {
                    rewritten.push_str(line);
                    rewritten.push_str("\r\n");
                }
            }
            rewritten.push_str("\r\n");
            (h, p, rewritten.into_bytes())
        };
        let source = match super::accept::forwarded_source_from_head(
            &head,
            source,
            &engine.forwarded_policy(),
        ) {
            Some(addr) if addr.port() == 0 => SocketAddr::new(addr.ip(), source.port()),
            Some(addr) => addr,
            None => source,
        };
        let mut target = target_of(inbound_tag, host, port, "tcp", Some(source), auth_user);
        set_domain_resolver(&mut target, domain_resolver);
        let mut prefix = leftover;
        if buf.len() > head_end {
            prefix.extend_from_slice(&buf[head_end..]);
        }
        if connect {
            // transport/http/server_conn.go serveConnect acknowledges the tunnel
            // before routing. Later failures close it without an HTTP error body.
            stream
                .write_all(format!("{version} 200 Connection established\r\n\r\n").as_bytes())
                .await?;
        }
        return relay_with_failure(
            engine,
            stream,
            target,
            prefix,
            |s| async move { Ok(s) },
            move |mut s, _, _| async move {
                if connect {
                    common::stream::reset_tcp_on_drop(&s);
                } else {
                    http_reject(
                        &mut s,
                        version,
                        http::StatusCode::BAD_GATEWAY,
                        head_only,
                        false,
                    )
                    .await?;
                }
                Ok(s)
            },
        )
        .await;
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

#[cfg(test)]
mod failure_tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn socks5_maps_typed_errors_only() {
        for (kind, code) in [
            (ErrorKind::PermissionDenied, 2),
            (ErrorKind::NetworkUnreachable, 3),
            (ErrorKind::HostUnreachable, 4),
            (ErrorKind::ConnectionRefused, 5),
            (ErrorKind::TimedOut, 1),
            (ErrorKind::UnexpectedEof, 1),
        ] {
            assert_eq!(socks5_failure(&Error::from(kind).into()), code);
        }
        #[cfg(unix)]
        {
            assert_eq!(
                socks5_failure(&Error::from_raw_os_error(libc::EPERM).into()),
                2
            );
            assert_eq!(
                socks5_failure(&Error::from_raw_os_error(libc::EACCES).into()),
                1
            );
        }
        assert_eq!(socks5_failure(&msg("connection refused")), 1);
    }
}
