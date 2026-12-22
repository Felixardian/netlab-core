//! MASQUE CONNECT-IP endpoint (client + server).
//!
//! Reference (official sing-box): `option/masque.go`,
//! `protocol/masque/{endpoint,client,server}.go`,
//! `transport/masque/{client,server,session,capsule,template}.go`
//! (DefaultPath `/.well-known/masque/ip/{target}/{ipproto}/`,
//! capsule types ADDRESS_ASSIGN=0x01 / ADDRESS_REQUEST=0x02 /
//! ROUTE_ADVERTISEMENT=0x03, upgrade token `connect-ip`).
//! Wire protocol: RFC 9484 (CONNECT-IP), RFC 9297 (HTTP Datagrams
//! + Capsule Protocol), RFC 9114 (HTTP/3), RFC 9204 (QPACK).
//!
//! The `h3` crate's `Protocol` type cannot express `:protocol:
//! connect-ip` (only webtransport/connect-udp), so this module
//! implements the minimal HTTP/3 + QPACK subset CONNECT-IP needs
//! over quinn: control stream SETTINGS (H3_DATAGRAM +
//! ENABLE_CONNECT_PROTOCOL), extended CONNECT, capsule stream,
//! QUIC datagrams with quarter-stream-id + context-id 0.
//! QPACK (transport::qpack): encoder uses literal/static
//! field lines; decoder implements the full dynamic table
//! (encoder-stream instructions, post-base references,
//! eviction) with capacity/blocked-streams advertised in
//! SETTINGS and decoder-stream acknowledgments returned.
//!
//! HTTP/1.1 (version 1, CONNECT upgrade) and HTTP/2 (version 2,
//! extended CONNECT) run capsule protocol over TCP; version 3
//! is HTTP/3 above. The client keeps one inner stack across
//! sessions: a dropped session reconnects with exponential
//! backoff (official transport/masque pool.go) and must retain
//! its assigned addresses. Route advertisements are enforced
//! in both directions once received/configured (a peer that
//! never advertises stays unrestricted, so WARP-style servers
//! keep working), and packets dropped by that enforcement, by
//! source validation, by MTU, or while disconnected get a
//! rate-limited synthesized ICMP error (transport/masque/
//! icmp.go, RFC 9484 §7.2.1) instead of a silent drop.
//! Address assignment is first-fit from the server `address`
//! prefixes. Flattened QUIC/HTTP2 tuning
//! (option/http.go) and `h3_congestion_control`
//! (new_reno/cubic/bbr/none) map onto quinn/h2; version fallback
//! tries lower HTTP versions unless disabled; detour works for
//! all versions (QUIC over a detour packet connection); server
//! versions default [1,2,3] with TLS required only for HTTP/3
//! (plain HTTP/1.1 otherwise); users[].address reserves client
//! addresses; warp peer_public_key pins the peer SPKI.

use crate::stack::{
    parse_addresses, start_stack, user_pool_candidate, Forwarder, StackHandle, StackOptions,
};
use adapter::DialContext;
use common::{msg, CoreError};
use option::{MasqueClientOptions, MasqueServerOptions};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex};

const DEFAULT_PATH: &str = "/.well-known/masque/ip/{target}/{ipproto}/";
const DEFAULT_MTU: usize = 1280;

// ---- QUIC varint (RFC 9000 §16) ----

pub(crate) fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub(crate) fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for byte in &buf[1..len] {
        value = (value << 8) | *byte as u64;
    }
    Some((value, len))
}

// ---- QPACK (RFC 9204, transport::qpack) ----

pub(crate) fn qpack_encode(headers: &[(String, String)]) -> Vec<u8> {
    transport::qpack::encode(headers)
}

/// Per-connection QPACK decoder state plus the decoder-stream
/// sender for acknowledgment instructions.
#[derive(Clone)]
struct QpackPeer {
    decoder: Arc<Mutex<transport::qpack::QpackDecoder>>,
    decoder_send: Arc<Mutex<Option<quinn::SendStream>>>,
}

impl QpackPeer {
    async fn flush_instructions(&self) {
        let instructions = self.decoder.lock().await.take_decoder_instructions();
        if instructions.is_empty() {
            return;
        }
        if let Some(send) = self.decoder_send.lock().await.as_mut() {
            let _ = send.write_all(&instructions).await;
        }
    }

    /// Decode a header block, waiting briefly for encoder-stream
    /// inserts it references (blocked streams, RFC 9204 §2.1.2).
    async fn decode(
        &self,
        block: &[u8],
        stream_id: u64,
    ) -> Result<Vec<(String, String)>, CoreError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            {
                let mut decoder = self.decoder.lock().await;
                let required = decoder.required_insert_count(block)?;
                if required <= decoder.insert_count() {
                    let headers = decoder.decode(block, Some(stream_id))?;
                    drop(decoder);
                    self.flush_instructions().await;
                    return Ok(headers);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(msg("qpack: header block blocked on encoder stream"));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

// ---- HTTP/3 frames ----

const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const SETTING_H3_DATAGRAM: u64 = 0x33;
const STREAM_CONTROL: u64 = 0x00;
const STREAM_QPACK_ENCODER: u64 = 0x02;
const STREAM_QPACK_DECODER: u64 = 0x03;

fn h3_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, frame_type);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn settings_frame() -> Vec<u8> {
    let mut payload = Vec::new();
    put_varint(&mut payload, SETTING_QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut payload, transport::qpack::QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut payload, SETTING_QPACK_BLOCKED_STREAMS);
    put_varint(&mut payload, transport::qpack::QPACK_BLOCKED_STREAMS);
    put_varint(&mut payload, SETTING_H3_DATAGRAM);
    put_varint(&mut payload, 1);
    put_varint(&mut payload, SETTING_ENABLE_CONNECT_PROTOCOL);
    put_varint(&mut payload, 1);
    h3_frame(FRAME_SETTINGS, &payload)
}

async fn open_control_streams(conn: &quinn::Connection) -> Result<QpackPeer, CoreError> {
    let peer = QpackPeer {
        decoder: Arc::new(Mutex::new(transport::qpack::QpackDecoder::new())),
        decoder_send: Arc::new(Mutex::new(None)),
    };
    for stream_type in [STREAM_CONTROL, STREAM_QPACK_ENCODER, STREAM_QPACK_DECODER] {
        let mut send = conn
            .open_uni()
            .await
            .map_err(|e| msg(format!("masque: open control stream: {e}")))?;
        let mut data = Vec::new();
        put_varint(&mut data, stream_type);
        if stream_type == STREAM_CONTROL {
            data.extend_from_slice(&settings_frame());
        }
        send.write_all(&data)
            .await
            .map_err(|e| msg(format!("masque: write control stream: {e}")))?;
        if stream_type == STREAM_QPACK_DECODER {
            *peer.decoder_send.lock().await = Some(send);
        } else {
            // Keep streams open for the connection lifetime.
            runtime::spawn_scoped(async move {
                let _ = send.stopped().await;
            });
        }
    }
    // Peer uni streams: feed the QPACK encoder stream into the
    // decoder, drain control/decoder streams.
    let conn_uni = conn.clone();
    let peer_uni = peer.clone();
    runtime::spawn_scoped(async move {
        while let Ok(mut recv) = conn_uni.accept_uni().await {
            let peer = peer_uni.clone();
            runtime::spawn_scoped(async move {
                let mut buf = vec![0u8; 4096];
                let mut stream_type: Option<u64> = None;
                let mut pending: Vec<u8> = Vec::new();
                while let Ok(Some(n)) = recv.read(&mut buf).await {
                    if stream_type.is_none() {
                        pending.extend_from_slice(&buf[..n]);
                        let Some((kind, used)) = get_varint(&pending) else {
                            continue;
                        };
                        stream_type = Some(kind);
                        pending.drain(..used);
                        if kind == STREAM_QPACK_ENCODER && !pending.is_empty() {
                            let data = std::mem::take(&mut pending);
                            let _ = peer.decoder.lock().await.feed_encoder(&data);
                            peer.flush_instructions().await;
                        }
                        continue;
                    }
                    if stream_type == Some(STREAM_QPACK_ENCODER) {
                        let _ = peer.decoder.lock().await.feed_encoder(&buf[..n]);
                        peer.flush_instructions().await;
                    }
                }
            });
        }
    });
    Ok(peer)
}

/// Read one H3 frame from a stream buffer reader.
struct FrameReader {
    recv: quinn::RecvStream,
    buf: Vec<u8>,
    qpack: QpackPeer,
    stream_id: u64,
}

impl FrameReader {
    async fn read_exact(&mut self, count: usize) -> Result<Vec<u8>, CoreError> {
        while self.buf.len() < count {
            let mut chunk = vec![0u8; 16384];
            match self.recv.read(&mut chunk).await {
                Ok(Some(n)) => self.buf.extend_from_slice(&chunk[..n]),
                Ok(None) => return Err(msg("masque: stream closed")),
                Err(e) => return Err(msg(format!("masque: read stream: {e}"))),
            }
        }
        Ok(self.buf.drain(..count).collect())
    }

    async fn read_varint(&mut self) -> Result<u64, CoreError> {
        let first = self.read_exact(1).await?[0];
        let len = 1usize << (first >> 6);
        let mut bytes = vec![first];
        if len > 1 {
            bytes.extend_from_slice(&self.read_exact(len - 1).await?);
        }
        Ok(get_varint(&bytes).unwrap().0)
    }

    async fn read_frame(&mut self) -> Result<(u64, Vec<u8>), CoreError> {
        let frame_type = self.read_varint().await?;
        let len = self.read_varint().await? as usize;
        if len > 1 << 20 {
            return Err(msg("masque: frame too large"));
        }
        let payload = self.read_exact(len).await?;
        Ok((frame_type, payload))
    }

    async fn read_headers(&mut self) -> Result<Vec<(String, String)>, CoreError> {
        loop {
            let (frame_type, payload) = self.read_frame().await?;
            if frame_type == FRAME_HEADERS {
                return self.qpack.decode(&payload, self.stream_id).await;
            }
            // Skip unknown frames before HEADERS (RFC 9114 §7.2).
        }
    }
}

// ---- Capsules (RFC 9484 §4, transport/masque/capsule.go) ----

const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;
const CAPSULE_DATAGRAM: u64 = 0x00;

fn capsule(capsule_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, capsule_type);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn address_capsule(capsule_type: u64, addresses: &[(u64, IpAddr, u8)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (request_id, ip, bits) in addresses {
        put_varint(&mut payload, *request_id);
        match ip {
            IpAddr::V4(v4) => {
                payload.push(4);
                payload.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                payload.push(6);
                payload.extend_from_slice(&v6.octets());
            }
        }
        payload.push(*bits);
    }
    capsule(capsule_type, &payload)
}

fn parse_address_capsule(payload: &[u8]) -> Result<Vec<(u64, IpAddr, u8)>, CoreError> {
    let mut out = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (request_id, used) =
            get_varint(rest).ok_or_else(|| msg("masque: truncated address capsule"))?;
        rest = &rest[used..];
        let version = *rest
            .first()
            .ok_or_else(|| msg("masque: truncated address"))?;
        let addr_len = match version {
            4 => 4,
            6 => 16,
            other => return Err(msg(format!("masque: invalid IP version: {other}"))),
        };
        if rest.len() < 1 + addr_len + 1 {
            return Err(msg("masque: truncated address"));
        }
        let ip = if addr_len == 4 {
            IpAddr::V4(std::net::Ipv4Addr::new(rest[1], rest[2], rest[3], rest[4]))
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[1..17]);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        };
        let bits = rest[1 + addr_len];
        rest = &rest[1 + addr_len + 1..];
        out.push((request_id, ip, bits));
    }
    Ok(out)
}

fn route_capsule(routes: &[(IpAddr, IpAddr, u8)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (start, end, protocol) in routes {
        match start {
            IpAddr::V4(v4) => {
                payload.push(4);
                payload.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                payload.push(6);
                payload.extend_from_slice(&v6.octets());
            }
        }
        match end {
            IpAddr::V4(v4) => payload.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => payload.extend_from_slice(&v6.octets()),
        }
        payload.push(*protocol);
    }
    capsule(CAPSULE_ROUTE_ADVERTISEMENT, &payload)
}

fn prefix_range(ip: IpAddr, bits: u8) -> (IpAddr, IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            let addr = u32::from(v4);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits.min(32))
            };
            (
                IpAddr::V4((addr & mask).into()),
                IpAddr::V4((addr | !mask).into()),
            )
        }
        IpAddr::V6(v6) => {
            let addr = u128::from(v6);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits.min(128))
            };
            (
                IpAddr::V6((addr & mask).into()),
                IpAddr::V6((addr | !mask).into()),
            )
        }
    }
}

/// One ROUTE_ADVERTISEMENT address range (RFC 9484 §4.7.3):
/// inclusive start/end plus an IP protocol number (0 = all;
/// ICMP is always allowed inside the range).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteRange {
    start: IpAddr,
    end: IpAddr,
    protocol: u8,
}

impl RouteRange {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.start, self.end, ip) {
            (IpAddr::V4(start), IpAddr::V4(end), IpAddr::V4(ip)) => {
                u32::from(start) <= u32::from(ip) && u32::from(ip) <= u32::from(end)
            }
            (IpAddr::V6(start), IpAddr::V6(end), IpAddr::V6(ip)) => {
                u128::from(start) <= u128::from(ip) && u128::from(ip) <= u128::from(end)
            }
            _ => false,
        }
    }

    fn allows(&self, ip: IpAddr, protocol: u8) -> bool {
        self.contains(ip)
            && (self.protocol == 0
                || self.protocol == protocol
                || protocol == transport::stack::PROTO_ICMPV4
                || protocol == transport::stack::PROTO_ICMPV6)
    }

    /// Range width for most-specific-match dispatch.
    fn width(&self) -> u128 {
        match (self.start, self.end) {
            (IpAddr::V4(start), IpAddr::V4(end)) => (u32::from(end) - u32::from(start)) as u128,
            (IpAddr::V6(start), IpAddr::V6(end)) => u128::from(end) - u128::from(start),
            _ => u128::MAX,
        }
    }
}

fn ip_version(ip: IpAddr) -> u8 {
    if ip.is_ipv6() {
        6
    } else {
        4
    }
}

fn routes_allow(routes: &[RouteRange], ip: IpAddr, protocol: u8) -> bool {
    routes.iter().any(|route| route.allows(ip, protocol))
}

/// Parse + validate a ROUTE_ADVERTISEMENT payload. Ordering
/// violations (version, then protocol, then non-overlapping
/// ranges) and protocol-0/non-zero overlaps are malformed:
/// RFC 9484 §4.7.3 requires aborting the request stream.
fn parse_route_capsule(payload: &[u8]) -> Result<Vec<RouteRange>, CoreError> {
    let mut routes = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let version = rest[0];
        let addr_len = match version {
            4 => 4,
            6 => 16,
            other => {
                return Err(msg(format!(
                    "masque: invalid route advertisement IP version: {other}"
                )))
            }
        };
        if rest.len() < 1 + addr_len * 2 + 1 {
            return Err(msg("masque: truncated route advertisement"));
        }
        let read_ip = |bytes: &[u8]| -> IpAddr {
            if addr_len == 4 {
                IpAddr::V4(std::net::Ipv4Addr::new(
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ))
            } else {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                IpAddr::V6(std::net::Ipv6Addr::from(octets))
            }
        };
        let start = read_ip(&rest[1..1 + addr_len]);
        let end = read_ip(&rest[1 + addr_len..1 + addr_len * 2]);
        let protocol = rest[1 + addr_len * 2];
        rest = &rest[1 + addr_len * 2 + 1..];
        if start > end {
            return Err(msg("masque: route advertisement start after end"));
        }
        routes.push(RouteRange {
            start,
            end,
            protocol,
        });
    }
    for pair in routes.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        let ordered = ip_version(a.start) < ip_version(b.start)
            || (ip_version(a.start) == ip_version(b.start)
                && (a.protocol < b.protocol || (a.protocol == b.protocol && a.end < b.start)));
        if !ordered {
            return Err(msg("masque: route advertisement ranges out of order"));
        }
    }
    for (i, a) in routes.iter().enumerate() {
        for b in &routes[i + 1..] {
            let overlap =
                ip_version(a.start) == ip_version(b.start) && a.start <= b.end && b.start <= a.end;
            if overlap && (a.protocol == 0) != (b.protocol == 0) {
                return Err(msg(
                    "masque: route advertisement protocol-0 range overlaps a protocol range",
                ));
            }
        }
    }
    Ok(routes)
}

fn route_capsule_ranges(routes: &[RouteRange]) -> Vec<u8> {
    let tuples: Vec<(IpAddr, IpAddr, u8)> = routes
        .iter()
        .map(|route| (route.start, route.end, route.protocol))
        .collect();
    route_capsule(&tuples)
}

/// Configured `advertise_routes` as normalized ranges: sorted
/// in capsule order with overlapping/adjacent prefixes merged
/// (a sender must not advertise overlapping ranges). `None`
/// when unconfigured (unrestricted); `Some(vec![])` when
/// configured but nothing parseable (advertises nothing).
fn advertised_route_ranges(values: &[String]) -> Option<Vec<RouteRange>> {
    if values.is_empty() {
        return None;
    }
    let mut routes: Vec<RouteRange> = parse_addresses(values)
        .iter()
        .map(|(ip, bits)| {
            let (start, end) = prefix_range(*ip, *bits);
            RouteRange {
                start,
                end,
                protocol: 0,
            }
        })
        .collect();
    routes.sort_by_key(|route| (ip_version(route.start), route.start));
    let mut merged: Vec<RouteRange> = Vec::new();
    for route in routes {
        if let Some(last) = merged.last_mut() {
            let adjacent = ip_version(last.start) == ip_version(route.start)
                && match (last.end, route.start) {
                    (IpAddr::V4(end), IpAddr::V4(start)) => {
                        (u32::from(end) as u64) + 1 >= u32::from(start) as u64
                    }
                    (IpAddr::V6(end), IpAddr::V6(start)) => {
                        u128::from(end).saturating_add(1) >= u128::from(start)
                    }
                    _ => false,
                };
            if adjacent {
                if route.end > last.end {
                    last.end = route.end;
                }
                continue;
            }
        }
        merged.push(route);
    }
    Some(merged)
}

fn ip_in_prefix(ip: IpAddr, network: IpAddr, bits: u8) -> bool {
    let (start, end) = prefix_range(network, bits);
    RouteRange {
        start,
        end,
        protocol: 0,
    }
    .contains(ip)
}

fn ip_in_prefixes(ip: IpAddr, prefixes: &[(IpAddr, u8)]) -> bool {
    prefixes
        .iter()
        .any(|(network, bits)| ip_in_prefix(ip, *network, *bits))
}

/// Why a packet was dropped by enforcement; maps to an ICMP
/// error kind for synthesis (RFC 9484 §7.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IcmpErrorKind {
    NoRoute,
    AdminProhibited,
    InvalidSource,
    PacketTooBig(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketVerdict {
    Forward,
    /// Malformed packet: drop without an ICMP error.
    Drop,
    Reject(IcmpErrorKind),
}

/// Client outbound (inner stack -> peer): source must be an
/// assigned prefix or a locally advertised route, destination
/// must be inside the peer's advertised routes once the peer
/// has advertised any (`None` = never advertised, unrestricted).
fn client_outbound_verdict(
    packet: &[u8],
    local_addresses: &[(IpAddr, u8)],
    local_routes: &Option<Vec<RouteRange>>,
    peer_routes: &Option<Vec<RouteRange>>,
    mtu: usize,
) -> PacketVerdict {
    let Some(parsed) = transport::stack::parse_ip(packet) else {
        return PacketVerdict::Drop;
    };
    if packet.len() > mtu {
        return PacketVerdict::Reject(IcmpErrorKind::PacketTooBig(mtu));
    }
    let source_ok = ip_in_prefixes(parsed.src, local_addresses)
        || local_routes
            .as_ref()
            .is_some_and(|routes| routes_allow(routes, parsed.src, parsed.protocol));
    if !source_ok {
        return PacketVerdict::Reject(IcmpErrorKind::InvalidSource);
    }
    if let Some(routes) = peer_routes {
        if !routes_allow(routes, parsed.dst, parsed.protocol) {
            return PacketVerdict::Reject(IcmpErrorKind::AdminProhibited);
        }
    }
    PacketVerdict::Forward
}

/// Client inbound (peer -> inner stack): destination must be
/// an assigned prefix or a locally advertised route (when
/// configured); anything else is not ours to route.
fn client_inbound_verdict(
    packet: &[u8],
    local_addresses: &[(IpAddr, u8)],
    local_routes: &Option<Vec<RouteRange>>,
    mtu: usize,
) -> PacketVerdict {
    let Some(parsed) = transport::stack::parse_ip(packet) else {
        return PacketVerdict::Drop;
    };
    if packet.len() > mtu {
        return PacketVerdict::Reject(IcmpErrorKind::PacketTooBig(mtu));
    }
    if parsed.src.is_unspecified() || parsed.src.is_multicast() {
        return PacketVerdict::Reject(IcmpErrorKind::InvalidSource);
    }
    let destination_ok = ip_in_prefixes(parsed.dst, local_addresses)
        || local_routes
            .as_ref()
            .is_some_and(|routes| routes_allow(routes, parsed.dst, parsed.protocol));
    if !destination_ok {
        return PacketVerdict::Reject(IcmpErrorKind::AdminProhibited);
    }
    PacketVerdict::Forward
}

/// Server inbound (client -> inner stack/forwarder): source
/// must be the client's assigned prefix or inside the routes
/// the client advertised; destination must be the gateway
/// prefix or inside the server's advertised routes (when
/// configured, otherwise unrestricted).
fn server_inbound_verdict(
    packet: &[u8],
    client_addresses: &[(IpAddr, u8)],
    peer_routes: &Option<Vec<RouteRange>>,
    local_routes: &Option<Vec<RouteRange>>,
    gateway_addresses: &[(IpAddr, u8)],
    mtu: usize,
) -> PacketVerdict {
    let Some(parsed) = transport::stack::parse_ip(packet) else {
        return PacketVerdict::Drop;
    };
    if packet.len() > mtu {
        return PacketVerdict::Reject(IcmpErrorKind::PacketTooBig(mtu));
    }
    let source_ok = ip_in_prefixes(parsed.src, client_addresses)
        || peer_routes
            .as_ref()
            .is_some_and(|routes| routes_allow(routes, parsed.src, parsed.protocol));
    if !source_ok {
        return PacketVerdict::Reject(IcmpErrorKind::InvalidSource);
    }
    let destination_ok = ip_in_prefixes(parsed.dst, gateway_addresses)
        || match local_routes {
            None => true,
            Some(routes) => routes_allow(routes, parsed.dst, parsed.protocol),
        };
    if !destination_ok {
        return PacketVerdict::Reject(IcmpErrorKind::AdminProhibited);
    }
    PacketVerdict::Forward
}

/// Synthesize an ICMP error answering `original`
/// (transport/masque/icmp.go). `error_src` is the reporting
/// interface address when known (gateway/assigned); otherwise
/// the original destination, matching reject-style replies.
/// Returns `None` when no error may be sent: unparseable,
/// fragmented, multicast/unspecified endpoints, or the
/// original is itself an ICMP error (never error-on-error).
fn synthesize_icmp_error(
    original: &[u8],
    error_src: Option<IpAddr>,
    kind: IcmpErrorKind,
) -> Option<Vec<u8>> {
    let parsed = transport::stack::parse_ip(original)?;
    if parsed.fragmented
        || parsed.src.is_unspecified()
        || parsed.src.is_multicast()
        || parsed.dst.is_multicast()
        || parsed.dst == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
    {
        return None;
    }
    let payload = &original[parsed.payload_offset.min(original.len())..];
    let is_icmp_error = match parsed.protocol {
        transport::stack::PROTO_ICMPV4 => {
            matches!(payload.first(), Some(3 | 4 | 5 | 11 | 12))
        }
        transport::stack::PROTO_ICMPV6 => payload.first().is_some_and(|kind| *kind < 128),
        _ => false,
    };
    if is_icmp_error {
        return None;
    }
    let (icmp_type, code) = match (parsed.dst, kind) {
        (IpAddr::V4(_), IcmpErrorKind::NoRoute) => (3, 0),
        (IpAddr::V4(_), IcmpErrorKind::AdminProhibited) => (3, 13),
        (IpAddr::V4(_), IcmpErrorKind::InvalidSource) => (3, 13),
        (IpAddr::V4(_), IcmpErrorKind::PacketTooBig(_)) => (3, 4),
        (IpAddr::V6(_), IcmpErrorKind::NoRoute) => (1, 0),
        (IpAddr::V6(_), IcmpErrorKind::AdminProhibited) => (1, 1),
        (IpAddr::V6(_), IcmpErrorKind::InvalidSource) => (1, 5),
        (IpAddr::V6(_), IcmpErrorKind::PacketTooBig(_)) => (2, 0),
    };
    // RFC 792: IPv4 header + 64 bits. RFC 4443: as much of
    // the invoking packet as fits a 1280-byte MTU.
    let quote_len = match parsed.dst {
        IpAddr::V4(_) => (parsed.ip_header_len + 8).min(original.len()),
        IpAddr::V6(_) => original.len().min(1280 - 40 - 8),
    };
    let mut message = vec![icmp_type, code, 0, 0, 0, 0, 0, 0];
    if let IcmpErrorKind::PacketTooBig(mtu) = kind {
        match parsed.dst {
            IpAddr::V4(_) => {
                message[6..8].copy_from_slice(&(mtu.min(u16::MAX as usize) as u16).to_be_bytes());
            }
            IpAddr::V6(_) => {
                message[4..8].copy_from_slice(&(mtu as u32).to_be_bytes());
            }
        }
    }
    message.extend_from_slice(&original[..quote_len]);
    let src = error_src
        .filter(|src| src.is_ipv6() == parsed.src.is_ipv6() && !src.is_unspecified())
        .unwrap_or(parsed.dst);
    let packet = common::build_icmp_packet(src, parsed.src, &message);
    if packet.is_empty() {
        None
    } else {
        Some(packet)
    }
}

/// ICMP error rate limit (RFC 4443 §2.4): at most 20 errors
/// per second per session/direction, so enforcement drops
/// cannot be turned into an error flood.
struct IcmpRateLimiter {
    window_start: Instant,
    count: u32,
}

impl IcmpRateLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= 20 {
            return false;
        }
        self.count += 1;
        true
    }

    fn synthesize(
        &mut self,
        original: &[u8],
        error_src: Option<IpAddr>,
        kind: IcmpErrorKind,
    ) -> Option<Vec<u8>> {
        let packet = synthesize_icmp_error(original, error_src, kind)?;
        if self.allow(Instant::now()) {
            Some(packet)
        } else {
            None
        }
    }
}

/// Client reconnect backoff (transport/masque pool.go):
/// 1s doubling to a 30s cap across consecutive failures and
/// short-lived sessions; a session that stayed up at least
/// 30s resets the sequence.
struct ReconnectBackoff {
    failures: u32,
}

impl ReconnectBackoff {
    const BASE: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(30);
    const STABLE: Duration = Duration::from_secs(30);

    fn new() -> Self {
        Self { failures: 0 }
    }

    fn next_delay(&mut self, session_uptime: Option<Duration>) -> Duration {
        if session_uptime.is_some_and(|uptime| uptime >= Self::STABLE) {
            self.failures = 0;
        }
        let shift = self.failures.min(5);
        let delay = Self::BASE
            .checked_mul(1 << shift)
            .unwrap_or(Self::MAX)
            .min(Self::MAX);
        self.failures = self.failures.saturating_add(1);
        delay
    }
}

fn expand_path(path: &str) -> String {
    // transport/masque/template.go Expand: target/ipproto become *.
    let template = if path.is_empty() { DEFAULT_PATH } else { path };
    template.replace("{target}", "*").replace("{ipproto}", "*")
}

/// Server-side template match (transport/masque template):
/// the configured path is a URI template whose
/// {target}/{ipproto} variables (and literal `*` from an
/// expanded client path) match one path segment each;
/// every other segment must match exactly. Query strings
/// are not part of the template.
fn path_matches(template: &str, actual: &str) -> bool {
    let template = if template.is_empty() {
        DEFAULT_PATH
    } else {
        template
    };
    let actual = actual.split('?').next().unwrap_or(actual);
    let mut template_segments = template.split('/');
    let mut actual_segments = actual.split('/');
    loop {
        match (template_segments.next(), actual_segments.next()) {
            (None, None) => return true,
            (Some(expected), Some(got)) => {
                if matches!(expected, "{target}" | "{ipproto}" | "*") {
                    if got.is_empty() {
                        return false;
                    }
                } else if expected != got {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// h3_congestion_control=none: unbounded window, loss ignored
/// (option/h3_congestion.go).
#[derive(Debug)]
struct NoCongestionConfig;
#[derive(Debug, Clone)]
struct NoCongestion;
impl quinn::congestion::Controller for NoCongestion {
    fn on_congestion_event(
        &mut self,
        _now: std::time::Instant,
        _sent: std::time::Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
    }
    fn on_mtu_update(&mut self, _new_mtu: u16) {}
    fn window(&self) -> u64 {
        u64::MAX / 4
    }
    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        self.window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}
impl quinn::congestion::ControllerFactory for NoCongestionConfig {
    fn build(
        self: Arc<Self>,
        _now: std::time::Instant,
        _current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        Box::new(NoCongestion)
    }
}

/// QUIC transport from flattened QUICOptions (option/http.go)
/// plus h3_congestion_control (option/h3_congestion.go).
fn transport_config(
    quic: &option::QuicOptions,
    h3_congestion_control: &str,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    let idle = quic
        .idle_timeout
        .as_deref()
        .and_then(option::parse_duration)
        .unwrap_or(Duration::from_secs(60));
    transport.max_idle_timeout(Some(idle.try_into().unwrap()));
    let keep_alive = quic
        .keep_alive_period
        .as_deref()
        .and_then(option::parse_duration)
        .unwrap_or(Duration::from_secs(15));
    transport.keep_alive_interval(Some(keep_alive));
    if let Some(window) = quic.stream_receive_window.filter(|w| *w > 0) {
        if let Ok(window) = quinn::VarInt::from_u64(window) {
            transport.stream_receive_window(window);
        }
    }
    if let Some(window) = quic.connection_receive_window.filter(|w| *w > 0) {
        if let Ok(window) = quinn::VarInt::from_u64(window) {
            transport.receive_window(window);
        }
    }
    if quic.max_concurrent_streams > 0 {
        if let Ok(streams) = quinn::VarInt::from_u64(quic.max_concurrent_streams as u64) {
            transport.max_concurrent_bidi_streams(streams);
            transport.max_concurrent_uni_streams(streams);
        }
    }
    if quic.initial_packet_size > 0 {
        transport.initial_mtu(quic.initial_packet_size.min(u16::MAX as i64) as u16);
    }
    if quic.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    match h3_congestion_control {
        "new_reno" => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        "cubic" => {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
        }
        "bbr" => {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        "none" => {
            transport.congestion_controller_factory(Arc::new(NoCongestionConfig));
        }
        _ => {}
    }
    transport
}

/// Shared session pump: inner packets <-> QUIC datagrams +
/// capsule stream. `assigned` is filled by ADDRESS_ASSIGN on the
/// client before the stack starts.
type PacketSender = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// One registered masque-server session for return-traffic
/// dispatch: exact assigned addresses win, then the most
/// specific client-advertised route containing the destination.
struct ServerSession {
    client_addresses: Vec<(IpAddr, u8)>,
    peer_routes: Arc<std::sync::Mutex<Option<Vec<RouteRange>>>>,
    sender: PacketSender,
}

type SessionRegistry = Arc<Mutex<Vec<Arc<ServerSession>>>>;

/// Capsule events surfaced to the session owner (client
/// supervisor / server handler) instead of being drained.
enum CapsuleEvent {
    AddressAssign(Vec<(IpAddr, u8)>),
    AddressRequest(Vec<(u64, IpAddr, u8)>),
    Routes(Result<Vec<RouteRange>, CoreError>),
}

fn capsule_event(capsule_type: u64, payload: &[u8]) -> Option<CapsuleEvent> {
    match capsule_type {
        CAPSULE_ADDRESS_ASSIGN => parse_address_capsule(payload).ok().map(|assigned| {
            CapsuleEvent::AddressAssign(
                assigned
                    .into_iter()
                    .map(|(_, ip, bits)| (ip, bits))
                    .collect(),
            )
        }),
        CAPSULE_ADDRESS_REQUEST => parse_address_capsule(payload)
            .ok()
            .map(CapsuleEvent::AddressRequest),
        CAPSULE_ROUTE_ADVERTISEMENT => Some(CapsuleEvent::Routes(parse_route_capsule(payload))),
        _ => None,
    }
}

struct Session {
    conn: quinn::Connection,
    stream_id: u64,
    send: Arc<Mutex<quinn::SendStream>>,
    include_context_id: bool,
}

impl Session {
    async fn write_capsules(&self, data: &[u8]) -> Result<(), CoreError> {
        let frame = h3_frame(FRAME_DATA, data);
        self.send
            .lock()
            .await
            .write_all(&frame)
            .await
            .map_err(|e| msg(format!("masque: write capsule: {e}")))
    }

    fn send_packet(&self, packet: &[u8]) {
        let mut datagram = Vec::with_capacity(packet.len() + 2);
        put_varint(&mut datagram, self.stream_id / 4);
        if self.include_context_id {
            put_varint(&mut datagram, 0); // context ID 0 = IP packet
        }
        datagram.extend_from_slice(packet);
        let fallback = match self.conn.send_datagram(bytes::Bytes::from(datagram)) {
            Ok(()) => false,
            // Too large / unsupported / disabled: capsule
            // fallback (RFC 9297 §3.5).
            Err(quinn::SendDatagramError::TooLarge)
            | Err(quinn::SendDatagramError::UnsupportedByPeer)
            | Err(quinn::SendDatagramError::Disabled) => true,
            // Connection lost: capsule stream is dead too;
            // do not queue onto a dead connection.
            Err(quinn::SendDatagramError::ConnectionLost(_)) => false,
        };
        if fallback {
            let mut payload = Vec::new();
            if self.include_context_id {
                put_varint(&mut payload, 0);
            }
            payload.extend_from_slice(packet);
            let frame = h3_frame(FRAME_DATA, &capsule(CAPSULE_DATAGRAM, &payload));
            let send = self.send.clone();
            runtime::spawn_scoped(async move {
                let _ = send.lock().await.write_all(&frame).await;
            });
        }
    }
}

fn spawn_session_pumps(
    session: Arc<Session>,
    mut reader: FrameReader,
    inner_in: mpsc::Sender<Vec<u8>>,
    mut packet_out: mpsc::Receiver<Vec<u8>>,
    on_capsule: mpsc::Sender<CapsuleEvent>,
    closed: mpsc::Sender<()>,
) -> Vec<tokio::task::JoinHandle<()>> {
    // Outbound inner packets -> datagrams.
    let session_out = session.clone();
    let closed_out = closed.clone();
    let outbound = runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out.recv().await {
            if session_out.conn.close_reason().is_some() {
                let _ = closed_out.try_send(());
                break;
            }
            session_out.send_packet(&packet);
        }
    });
    // Inbound datagrams -> inner.
    let conn = session.conn.clone();
    let session_capsule = session.clone();
    let session = session.clone();
    let inner_datagram = inner_in.clone();
    let closed_datagram = closed.clone();
    let datagrams = runtime::spawn_scoped(async move {
        while let Ok(datagram) = conn.read_datagram().await {
            let Some((quarter_stream_id, used)) = get_varint(&datagram) else {
                continue;
            };
            if quarter_stream_id != session.stream_id / 4 {
                continue;
            }
            let rest = &datagram[used..];
            if session.include_context_id {
                let Some((context_id, used)) = get_varint(rest) else {
                    continue;
                };
                if context_id != 0 {
                    continue;
                }
                let _ = inner_datagram.send(rest[used..].to_vec()).await;
            } else {
                let _ = inner_datagram.send(rest.to_vec()).await;
            }
        }
        let _ = closed_datagram.try_send(());
    });
    // Capsule stream.
    let capsules = runtime::spawn_scoped(async move {
        let mut pending: Vec<u8> = Vec::new();
        loop {
            let frame = match reader.read_frame().await {
                Ok(frame) => frame,
                Err(_) => break,
            };
            if frame.0 != FRAME_DATA {
                continue;
            }
            pending.extend_from_slice(&frame.1);
            while let Some((capsule_type, used)) = get_varint(&pending) {
                let Some((len, used2)) = get_varint(&pending[used..]) else {
                    break;
                };
                let total = used + used2 + len as usize;
                if pending.len() < total {
                    break;
                }
                let payload = pending[used + used2..total].to_vec();
                pending.drain(..total);
                if capsule_type == CAPSULE_DATAGRAM {
                    if session_capsule.include_context_id {
                        if let Some((context_id, used)) = get_varint(&payload) {
                            if context_id == 0 {
                                let _ = inner_in.send(payload[used..].to_vec()).await;
                            }
                        }
                    } else {
                        let _ = inner_in.send(payload).await;
                    }
                } else if let Some(event) = capsule_event(capsule_type, &payload) {
                    let _ = on_capsule.send(event).await;
                }
            }
        }
        let _ = closed.try_send(());
    });
    vec![outbound, datagrams, capsules]
}

/// One established client session (any HTTP version), owned
/// by the reconnect supervisor. The inner stack outlives it:
/// `packet_tx`/`inbound_rx` are per-session, addresses must
/// match the stack's on every reconnect.
struct ClientConnection {
    addresses: Vec<(IpAddr, u8)>,
    packet_tx: mpsc::Sender<Vec<u8>>,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    event_rx: mpsc::Receiver<CapsuleEvent>,
    closed_rx: mpsc::Receiver<()>,
    initial_peer_routes: Option<Vec<RouteRange>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    close: Option<Box<dyn FnOnce() + Send>>,
}

impl ClientConnection {
    fn close(self) {
        if let Some(close) = self.close {
            close();
        }
        for task in self.tasks {
            task.abort();
        }
    }
}

pub async fn start_client(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let problems = options.common.start_problems("masque-client");
    if !problems.is_empty() {
        return Err(msg(format!(
            "masque-client endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    let first = connect_client_with_fallback(engine.clone(), &tag, &options).await?;
    let addresses = first.addresses.clone();
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        None,
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    runtime::spawn_scoped(run_client_supervisor(
        engine,
        tag,
        options,
        first,
        addresses,
        mtu,
        packet_out_rx,
        inner_tx,
    ));
    Ok(handle)
}

/// Version fallback (option/masque.go
/// disable_version_fallback): try the resolved version, then
/// lower HTTP versions; warp on version 2 never falls back.
/// Each attempt is time-bounded so a hung dial cannot stall
/// the reconnect loop forever.
async fn connect_client_with_fallback(
    engine: Arc<dyn DialContext>,
    tag: &str,
    options: &MasqueClientOptions,
) -> Result<ClientConnection, CoreError> {
    let resolved = if options.version == 0 {
        3
    } else {
        options.version
    };
    let warp_enabled = options.warp.as_ref().is_some_and(|w| w.enabled);
    let disable_fallback = options.disable_version_fallback || (warp_enabled && resolved == 2);
    let versions: Vec<i64> = if disable_fallback {
        vec![resolved]
    } else {
        (1..=resolved).rev().collect()
    };
    let mut last_err = msg(format!("masque-client endpoint {tag}: no version"));
    for version in versions {
        let mut attempt = options.clone();
        attempt.version = version;
        let attempt = tokio::time::timeout(
            Duration::from_secs(30),
            connect_client_attempt(engine.clone(), tag.to_string(), attempt),
        )
        .await;
        match attempt {
            Ok(Ok(connection)) => return Ok(connection),
            Ok(Err(e)) => {
                if version > 1 && !disable_fallback {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("endpoint", "masque-client", tag),
                        format!(
                            "masque-client endpoint {tag}: HTTP/{version} failed ({e}), falling back"
                        ),
                    );
                }
                last_err = e;
            }
            Err(_) => {
                last_err = msg(format!(
                    "masque-client endpoint {tag}: HTTP/{version} connect timeout"
                ));
                if version > 1 && !disable_fallback {
                    engine.log_tagged(
                        common::LogLevel::Warn,
                        &common::instance_log_tag("endpoint", "masque-client", tag),
                        format!(
                            "masque-client endpoint {tag}: HTTP/{version} timed out, falling back"
                        ),
                    );
                }
            }
        }
    }
    Err(last_err)
}

/// connection_rotation_interval (option/http.go, embedded
/// in the masque client): upstream the pooled HTTP/2/3
/// connection stops taking new tunnels once the interval
/// old (http2client rotateAt / client_h3.go acquire); the
/// live tunnel stream is never rotated mid-session. Here
/// every (re)connect already dials a fresh HTTP connection
/// for its single tunnel, so a new tunnel never lands on a
/// rotated-out connection; version 1 rejects the field at
/// parse, and a fallback HTTP/1 session ignores it, as
/// upstream.
///
/// Reconnect supervisor (transport/masque pool.go): owns the
/// stack packet channels across sessions, enforces route
/// advertisements in both directions, synthesizes ICMP errors
/// for enforcement/disconnect drops, and redials with
/// exponential backoff when a session ends. Peer route state
/// is retained across reconnects until the peer advertises a
/// superseding set; a reconnect must retain the stack's
/// addresses or it counts as a failed attempt.
#[allow(clippy::too_many_arguments)]
async fn run_client_supervisor(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
    first: ClientConnection,
    local_addresses: Vec<(IpAddr, u8)>,
    mtu: usize,
    mut packet_out_rx: mpsc::Receiver<Vec<u8>>,
    inner_tx: mpsc::Sender<Vec<u8>>,
) {
    let log_tag = common::instance_log_tag("endpoint", "masque-client", &tag);
    let local_routes = advertised_route_ranges(&options.advertise_routes);
    let mut peer_routes: Option<Vec<RouteRange>> = None;
    let mut backoff = ReconnectBackoff::new();
    let mut limiter = IcmpRateLimiter::new();
    let mut pending: Option<ClientConnection> = Some(first);
    // Reconnects request the stack's addresses explicitly so
    // server assignment cannot silently move the endpoint.
    let mut reconnect_options = options.clone();
    if reconnect_options.address.is_empty() {
        reconnect_options.address = local_addresses
            .iter()
            .map(|(ip, bits)| format!("{ip}/{bits}"))
            .collect();
        reconnect_options.address_mode.clear();
    }
    loop {
        let connection = match pending.take() {
            Some(connection) => connection,
            None => {
                match connect_client_with_fallback(engine.clone(), &tag, &reconnect_options).await {
                    Ok(connection) => {
                        let assigned: HashSet<IpAddr> =
                            connection.addresses.iter().map(|(ip, _)| *ip).collect();
                        let wanted: HashSet<IpAddr> =
                            local_addresses.iter().map(|(ip, _)| *ip).collect();
                        if assigned != wanted {
                            engine.log_tagged(
                                common::LogLevel::Warn,
                                &log_tag,
                                format!(
                                    "masque-client endpoint {tag}: reconnect assigned {assigned:?}, want {wanted:?}; retrying"
                                ),
                            );
                            connection.close();
                            let delay = backoff.next_delay(None);
                            if !wait_reconnect(delay, &mut packet_out_rx, &inner_tx, &mut limiter)
                                .await
                            {
                                return;
                            }
                            continue;
                        }
                        engine.log_tagged(
                            common::LogLevel::Info,
                            &log_tag,
                            format!("masque-client endpoint {tag}: reconnected"),
                        );
                        connection
                    }
                    Err(e) => {
                        let delay = backoff.next_delay(None);
                        engine.log_tagged(
                            common::LogLevel::Warn,
                            &log_tag,
                            format!(
                                "masque-client endpoint {tag}: reconnect failed ({e}), retrying in {delay:?}"
                            ),
                        );
                        if !wait_reconnect(delay, &mut packet_out_rx, &inner_tx, &mut limiter).await
                        {
                            return;
                        }
                        continue;
                    }
                }
            }
        };
        if connection.initial_peer_routes.is_some() {
            peer_routes = connection.initial_peer_routes.clone();
        }
        let session_start = Instant::now();
        let ClientConnection {
            addresses: _,
            packet_tx,
            mut inbound_rx,
            mut event_rx,
            mut closed_rx,
            initial_peer_routes: _,
            tasks,
            close,
        } = connection;
        // Route advertisements that arrived before the stack /
        // supervisor started take effect before any packet is
        // forwarded on this session.
        let mut malformed: Option<CoreError> = None;
        while let Ok(event) = event_rx.try_recv() {
            if let CapsuleEvent::Routes(routes) = event {
                match routes {
                    Ok(routes) => peer_routes = Some(routes),
                    Err(e) => malformed = Some(e),
                }
            }
        }
        if malformed.is_none() {
            'session: loop {
                tokio::select! {
                    packet = packet_out_rx.recv() => {
                        let Some(packet) = packet else {
                            if let Some(close) = close {
                                close();
                            }
                            for task in tasks {
                                task.abort();
                            }
                            return;
                        };
                        match client_outbound_verdict(
                            &packet,
                            &local_addresses,
                            &local_routes,
                            &peer_routes,
                            mtu,
                        ) {
                            PacketVerdict::Forward => {
                                match packet_tx.try_send(packet) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {}
                                    Err(mpsc::error::TrySendError::Closed(_)) => break 'session,
                                }
                            }
                            PacketVerdict::Drop => {}
                            PacketVerdict::Reject(kind) => {
                                if let Some(error) =
                                    limiter.synthesize(&packet, None, kind)
                                {
                                    let _ = inner_tx.try_send(error);
                                }
                            }
                        }
                    }
                    packet = inbound_rx.recv() => {
                        let Some(packet) = packet else { break 'session };
                        match client_inbound_verdict(
                            &packet,
                            &local_addresses,
                            &local_routes,
                            mtu,
                        ) {
                            PacketVerdict::Forward => {
                                let _ = inner_tx.try_send(packet);
                            }
                            PacketVerdict::Drop => {}
                            PacketVerdict::Reject(kind) => {
                                let error_src = transport::stack::parse_ip(&packet)
                                    .and_then(|parsed| {
                                        local_addresses
                                            .iter()
                                            .map(|(ip, _)| *ip)
                                            .find(|ip| ip.is_ipv6() == parsed.src.is_ipv6())
                                    });
                                if let Some(error) =
                                    limiter.synthesize(&packet, error_src, kind)
                                {
                                    let _ = packet_tx.try_send(error);
                                }
                            }
                        }
                    }
                    event = event_rx.recv() => {
                        match event {
                            Some(CapsuleEvent::Routes(Ok(routes))) => {
                                // Each advertisement supersedes
                                // the previous set (RFC 9484
                                // §4.7.3), including an empty one.
                                peer_routes = Some(routes);
                            }
                            Some(CapsuleEvent::Routes(Err(e))) => {
                                malformed = Some(e);
                                break 'session;
                            }
                            Some(_) => {}
                            None => break 'session,
                        }
                    }
                    _ = closed_rx.recv() => break 'session,
                }
            }
        }
        if let Some(close) = close {
            close();
        }
        for task in tasks {
            task.abort();
        }
        let uptime = session_start.elapsed();
        let delay = backoff.next_delay(Some(uptime));
        match &malformed {
            Some(e) => engine.log_tagged(
                common::LogLevel::Warn,
                &log_tag,
                format!(
                    "masque-client endpoint {tag}: malformed route advertisement ({e}), reconnecting in {delay:?}"
                ),
            ),
            None => engine.log_tagged(
                common::LogLevel::Warn,
                &log_tag,
                format!(
                    "masque-client endpoint {tag}: session closed after {uptime:?}, reconnecting in {delay:?}"
                ),
            ),
        }
        if !wait_reconnect(delay, &mut packet_out_rx, &inner_tx, &mut limiter).await {
            return;
        }
    }
}

/// Backoff wait between sessions: outbound packets are dropped
/// with a synthesized ICMP no-route error rather than queued
/// stale. Returns false when the stack side closed.
async fn wait_reconnect(
    delay: Duration,
    packet_out_rx: &mut mpsc::Receiver<Vec<u8>>,
    inner_tx: &mpsc::Sender<Vec<u8>>,
    limiter: &mut IcmpRateLimiter,
) -> bool {
    let deadline = tokio::time::Instant::now() + delay;
    loop {
        tokio::select! {
            packet = packet_out_rx.recv() => {
                let Some(packet) = packet else { return false };
                if let Some(error) =
                    limiter.synthesize(&packet, None, IcmpErrorKind::NoRoute)
                {
                    let _ = inner_tx.try_send(error);
                }
            }
            _ = tokio::time::sleep_until(deadline) => return true,
        }
    }
}

async fn connect_client_attempt(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
) -> Result<ClientConnection, CoreError> {
    let mut options = options;
    let warp_enabled = options.warp.as_ref().is_some_and(|w| w.enabled);
    if warp_enabled {
        // SBR warp{} shorthand = cf-connect-ip with Cloudflare
        // headers, no capsule context ID, static addresses.
        options.protocol = "cf-connect-ip".into();
        options.capsule_include_context_id = Some(false);
        if options.path.is_empty() {
            options.path = "/".into();
        }
        for (name, value) in [
            ("Host", "cloudflareaccess.com"),
            ("Cf-Connect-Proto", "cf-connect-ip"),
            ("Pq-Enabled", "false"),
        ] {
            if !options
                .headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name))
            {
                options.headers.push((name.into(), value.into()));
            }
        }
        let warp = options.warp.clone().unwrap();
        let mut tls = options.tls.clone().unwrap_or_default();
        tls.enabled = true;
        if tls.client_certificate.is_empty() && tls.client_key.is_empty() {
            // Self-signed client certificate from the warp EC key
            // (ui_warp.go enrollment shape).
            let key_pair = rcgen::KeyPair::from_pem(&warp.private_key)
                .map_err(|e| msg(format!("masque-client warp private_key: {e}")))?;
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
                .map_err(|e| msg(format!("masque-client warp cert: {e}")))?;
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "warp");
            let cert = params
                .self_signed(&key_pair)
                .map_err(|e| msg(format!("masque-client warp cert: {e}")))?;
            tls.client_certificate = vec![cert.pem()];
            tls.client_key = vec![warp.private_key.clone()];
        }
        if tls.server_name.is_none() {
            tls.server_name = Some("consumer-masque.cloudflareclient.com".into());
        }
        if !warp.peer_public_key.trim().is_empty() {
            // SPKI pin: SHA256 of the DER SubjectPublicKeyInfo
            // (PEM PUBLIC KEY or base64 DER).
            let der = if warp.peer_public_key.contains("BEGIN") {
                let body: String = warp
                    .peer_public_key
                    .lines()
                    .filter(|line| !line.contains("-----"))
                    .collect();
                base64_decode(body.trim())
            } else {
                base64_decode(warp.peer_public_key.trim())
            }
            .ok_or_else(|| msg("masque-client warp peer_public_key: invalid base64"))?;
            use sha2::Digest;
            let pin = base64_encode(&sha2::Sha256::digest(&der));
            if !tls.certificate_public_key_sha256.contains(&pin) {
                tls.certificate_public_key_sha256.push(pin);
            }
        }
        options.tls = Some(tls);
    }
    if options.version == 2 {
        return connect_client_http2(engine, tag, options).await;
    }
    if options.version == 1 {
        return connect_client_http1(engine, tag, options).await;
    }
    let resolver = options.common.domain_resolver.as_ref();
    let ips = engine
        .resolve_domain(
            &options.server,
            resolver.and_then(|r| r.server_tag()),
            resolver.and_then(|r| r.strategy.as_deref()),
            &tag,
            false,
        )
        .await?;
    let ip = ips.first().copied().ok_or_else(|| {
        msg(format!(
            "masque-client endpoint {tag}: server did not resolve"
        ))
    })?;
    let addr = SocketAddr::new(ip, options.server_port);
    let mut tls = options.tls.clone().unwrap_or_default();
    tls.enabled = true;
    if tls.alpn.is_empty() {
        tls.alpn = vec!["h3".to_string()];
    }
    let tls_config =
        transport::tls::tls_client_config(&tls, &options.server, Some(&[&rustls::version::TLS13]))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
            .map_err(|e| msg(format!("masque-client tls: {e}")))?,
    ));
    client_config.transport_config(Arc::new(transport_config(
        &options.quic,
        &options.h3_congestion_control,
    )));
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let runtime = quinn::default_runtime().ok_or_else(|| msg("masque-client: no runtime"))?;
    let socket: Arc<dyn quinn::AsyncUdpSocket> = if let Some(detour) = &options.common.detour {
        let leaf = engine.resolve_group_network(detour, 0, "udp")?;
        let dst = common::UdpAddr::new(options.server.clone(), options.server_port);
        let conn = Box::pin(engine.listen_packet_leaf(&leaf, &dst, &tag, 0)).await?;
        Arc::new(transport::quic::PacketConnSocket::new(conn, bind))
    } else {
        Arc::new(transport::quic::UdpSocketWrapper(Arc::new(
            platform::bind_udp(bind).await?,
        )))
    };
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .map_err(|e| msg(format!("masque-client: {e}")))?;
    endpoint.set_default_client_config(client_config);
    let server_name = tls
        .server_name
        .clone()
        .unwrap_or_else(|| options.server.clone());
    let conn = endpoint
        .connect(addr, &server_name)
        .map_err(|e| msg(format!("masque-client: {e}")))?
        .await
        .map_err(|e| msg(format!("masque-client connect: {e}")))?;
    let qpack = open_control_streams(&conn).await?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| msg(format!("masque-client open stream: {e}")))?;
    let stream_id = send.id().index() * 4;
    let mut headers: Vec<(String, String)> = vec![
        (":method".into(), "CONNECT".into()),
        (
            ":protocol".into(),
            if options.protocol.is_empty() {
                "connect-ip".into()
            } else {
                options.protocol.clone()
            },
        ),
        (":scheme".into(), "https".into()),
        (
            ":authority".into(),
            format!("{}:{}", options.server, options.server_port),
        ),
        (":path".into(), expand_path(&options.path)),
        ("capsule-protocol".into(), "?1".into()),
    ];
    if !options.username.is_empty() || !options.password.is_empty() {
        headers.push((
            "authorization".into(),
            format!(
                "Basic {}",
                base64_encode(format!("{}:{}", options.username, options.password).as_bytes())
            ),
        ));
    }
    headers.extend(options.headers.iter().cloned());
    let session = Arc::new(Session {
        conn: conn.clone(),
        stream_id,
        send: Arc::new(Mutex::new(send)),
        include_context_id: options.capsule_include_context_id.unwrap_or(true),
    });
    session
        .send
        .lock()
        .await
        .write_all(&h3_frame(FRAME_HEADERS, &qpack_encode(&headers)))
        .await
        .map_err(|e| msg(format!("masque-client write request: {e}")))?;
    let mut reader = FrameReader {
        recv,
        buf: Vec::new(),
        qpack,
        stream_id,
    };
    let response = tokio::time::timeout(Duration::from_secs(15), reader.read_headers())
        .await
        .map_err(|_| msg("masque-client: response timeout"))??;
    let status = response
        .iter()
        .find(|(name, _)| name == ":status")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    if status != "200" {
        return Err(msg(format!(
            "masque-client endpoint {tag}: unexpected status {status}"
        )));
    }
    // Request configured addresses (or let the server assign).
    let requested = parse_addresses(&options.address);
    if !requested.is_empty() && options.address_mode != "static" && !warp_enabled {
        let addresses: Vec<(u64, IpAddr, u8)> = requested
            .iter()
            .enumerate()
            .map(|(i, (ip, bits))| (i as u64, *ip, *bits))
            .collect();
        session
            .write_capsules(&address_capsule(CAPSULE_ADDRESS_REQUEST, &addresses))
            .await?;
    }
    if let Some(routes) = advertised_route_ranges(&options.advertise_routes) {
        session
            .write_capsules(&route_capsule_ranges(&routes))
            .await?;
    }
    // Wait briefly for ADDRESS_ASSIGN when no address configured,
    // collecting any route advertisement sent alongside it.
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (capsule_tx, mut capsule_rx) = mpsc::channel::<CapsuleEvent>(64);
    let (closed_tx, closed_rx) = mpsc::channel::<()>(4);
    let (inner_buffer_tx, inner_buffer_rx) = mpsc::channel::<Vec<u8>>(1024);
    let mut tasks = spawn_session_pumps(
        session.clone(),
        reader,
        inner_buffer_tx,
        packet_out_rx,
        capsule_tx,
        closed_tx,
    );
    let mut addresses = requested.clone();
    let mut initial_peer_routes = None;
    if addresses.is_empty() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while addresses.is_empty() && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, capsule_rx.recv()).await {
                Ok(Some(CapsuleEvent::AddressAssign(assigned))) => {
                    addresses.extend(assigned);
                }
                Ok(Some(CapsuleEvent::Routes(routes))) => {
                    initial_peer_routes = Some(routes?);
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    }
    if addresses.is_empty() {
        conn.close(0u32.into(), b"no address assigned");
        for task in tasks {
            task.abort();
        }
        return Err(msg(format!(
            "masque-client endpoint {tag}: no address assigned (configure address or server assignment)"
        )));
    }
    // Keep endpoint alive with the connection.
    tasks.push(runtime::spawn_scoped(async move {
        let _ = conn.closed().await;
        drop(endpoint);
    }));
    let close_conn = session.conn.clone();
    Ok(ClientConnection {
        addresses,
        packet_tx: packet_out_tx,
        inbound_rx: inner_buffer_rx,
        event_rx: capsule_rx,
        closed_rx,
        initial_peer_routes,
        tasks,
        close: Some(Box::new(move || {
            close_conn.close(0u32.into(), b"session closed");
        })),
    })
}

pub async fn start_server(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    let mut problems = options.common.start_problems("masque-server");
    problems.extend(crate::stack::listen_problems(&options.listen));
    if !problems.is_empty() {
        return Err(msg(format!(
            "masque-server endpoint {tag}: unimplemented fields: {}",
            problems.join(", ")
        )));
    }
    // Versions default [1,2,3]; TLS is required only for
    // HTTP/3, HTTP/1.1 may run plain (option/masque.go).
    let versions = if options.versions.is_empty() {
        vec![1, 2, 3]
    } else {
        options.versions.clone()
    };
    let tls = options.tls.clone().filter(|tls| tls.enabled);
    if versions.contains(&3) && tls.is_none() {
        return Err(msg(format!(
            "masque-server endpoint {tag}: TLS is required for HTTP/3"
        )));
    }
    if let Some(tls) = &tls {
        if tls.ech_enabled {
            return Err(msg(
                "tls ech: server ECH in masque-server endpoint unimplemented (TCP inbounds supported)",
            ));
        }
    }
    let bind: SocketAddr = options.listen.udp_socket_addr();
    let quic_endpoint = if versions.contains(&3) {
        let tls = tls.as_ref().expect("checked above");
        let tls_config = transport::tls::tls_server_config(tls, &["h3"])?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
                .map_err(|e| msg(format!("masque-server tls: {e}")))?,
        ));
        server_config.transport_config(Arc::new(transport_config(
            &options.quic,
            &options.h3_congestion_control,
        )));
        Some(
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(server_config),
                Arc::new(transport::quic::UdpSocketWrapper(Arc::new(
                    platform::bind_udp_listener(bind, &options.listen.dialer).await?,
                ))),
                quinn::default_runtime().ok_or_else(|| msg("masque-server: no runtime"))?,
            )
            .map_err(|e| msg(format!("masque-server listen: {e}")))?,
        )
    } else {
        None
    };
    let tcp_listener = if versions.contains(&1) || versions.contains(&2) {
        let tcp_bind: SocketAddr = options.listen.tcp_socket_addr();
        Some(
            platform::bind_tcp_listener(tcp_bind, &options.listen.dialer)
                .await
                .map_err(|e| msg(format!("masque-server tcp listen: {e}")))?,
        )
    } else {
        None
    };
    let addresses = parse_addresses(&options.address);
    if addresses.is_empty() {
        return Err(msg(format!(
            "masque-server endpoint {tag}: missing address"
        )));
    }
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    // Server stack: first address is the gateway; clients get
    // subsequent addresses from the same prefixes.
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let forwarder = Forwarder {
        engine: engine.clone(),
        inbound: tag.clone(),
        udp_timeout: options.common.udp_timeout_duration(),
        udp_nat_max: options.common.udp_nat_max,
        udp_mapping: crate::stack::nat_behavior(&options.common.udp_mapping),
        udp_filtering: crate::stack::nat_behavior(&options.common.udp_filtering),
    };
    let (handle, inner_tx) = start_stack(
        tag.clone(),
        addresses.clone(),
        mtu,
        options.common.udp_timeout_duration(),
        Some(forwarder),
        packet_out_tx,
        StackOptions::from_common(&options.common),
    )?;
    // Client session registry for return traffic: exact
    // assigned address first, then the most specific
    // client-advertised route (site-to-site). Packets for a
    // destination no session advertised are dropped here --
    // there is no peer left to signal.
    let sessions: SessionRegistry = Arc::new(Mutex::new(Vec::new()));
    let sessions_out = sessions.clone();
    let inner_dispatch = inner_tx.clone();
    runtime::spawn_scoped(async move {
        let mut limiter = IcmpRateLimiter::new();
        while let Some(packet) = packet_out_rx.recv().await {
            let Some(parsed) = transport::stack::parse_ip(&packet) else {
                continue;
            };
            let registered = sessions_out.lock().await.clone();
            let mut best: Option<(u128, Arc<ServerSession>)> = None;
            for session in registered {
                let width = if session
                    .client_addresses
                    .iter()
                    .any(|(ip, _)| *ip == parsed.dst)
                {
                    Some(0)
                } else {
                    let peer_routes = session.peer_routes.lock().unwrap();
                    peer_routes.as_ref().and_then(|routes| {
                        routes
                            .iter()
                            .filter(|route| route.allows(parsed.dst, parsed.protocol))
                            .map(|route| route.width())
                            .min()
                    })
                };
                if let Some(width) = width {
                    if best
                        .as_ref()
                        .is_none_or(|(best_width, _)| width < *best_width)
                    {
                        best = Some((width, session));
                    }
                }
            }
            let Some((_, session)) = best else {
                continue;
            };
            if packet.len() > mtu {
                // Signal the inner flow (PMTU) instead of
                // silently truncating at the session MTU.
                if let Some(error) =
                    limiter.synthesize(&packet, None, IcmpErrorKind::PacketTooBig(mtu))
                {
                    let _ = inner_dispatch.try_send(error);
                }
                continue;
            }
            (session.sender)(&packet);
        }
    });
    let assigned: Arc<Mutex<HashSet<IpAddr>>> = Arc::new(Mutex::new(HashSet::new()));
    if let Some(listener) = tcp_listener {
        let mut alpn: Vec<&str> = Vec::new();
        if versions.contains(&2) {
            alpn.push("h2");
        }
        if versions.contains(&1) {
            alpn.push("http/1.1");
        }
        let tcp_tls_config = match &tls {
            Some(tls) => Some(transport::tls::tls_server_config(tls, &alpn)?),
            None => None,
        };
        let tag_tcp = tag.clone();
        let options_tcp = options.clone();
        let addresses_tcp = addresses.clone();
        let inner_tcp = inner_tx.clone();
        let sessions_tcp = sessions.clone();
        let assigned_tcp = assigned.clone();
        runtime::spawn_scoped(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let tag = tag_tcp.clone();
                let options = options_tcp.clone();
                let addresses = addresses_tcp.clone();
                let tls_config = tcp_tls_config.clone();
                let inner_tx = inner_tcp.clone();
                let sessions = sessions_tcp.clone();
                let assigned = assigned_tcp.clone();
                runtime::spawn_scoped(async move {
                    let _ = serve_tcp_connection(
                        tag, options, addresses, tls_config, tcp, inner_tx, sessions, assigned,
                    )
                    .await;
                });
            }
        });
    }
    if let Some(endpoint) = quic_endpoint {
        runtime::spawn_scoped(async move {
            while let Some(incoming) = endpoint.accept().await {
                let engine = engine.clone();
                let tag = tag.clone();
                let options = options.clone();
                let addresses = addresses.clone();
                let inner_tx = inner_tx.clone();
                let sessions = sessions.clone();
                let assigned = assigned.clone();
                runtime::spawn_scoped(async move {
                    if let Err(e) = serve_connection(
                        engine, &tag, &options, &addresses, incoming, inner_tx, sessions, assigned,
                    )
                    .await
                    {
                        let _ = e;
                    }
                });
            }
        });
    }
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection(
    _engine: Arc<dyn DialContext>,
    tag: &str,
    options: &MasqueServerOptions,
    addresses: &[(IpAddr, u8)],
    incoming: quinn::Incoming,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: SessionRegistry,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
) -> Result<(), CoreError> {
    let conn = incoming
        .await
        .map_err(|e| msg(format!("masque-server accept: {e}")))?;
    let qpack = open_control_streams(&conn).await?;
    let (send, recv) = conn
        .accept_bi()
        .await
        .map_err(|e| msg(format!("masque-server accept stream: {e}")))?;
    let stream_id = send.id().index() * 4;
    let mut reader = FrameReader {
        recv,
        buf: Vec::new(),
        qpack,
        stream_id,
    };
    let headers = tokio::time::timeout(Duration::from_secs(15), reader.read_headers())
        .await
        .map_err(|_| msg("masque-server: request timeout"))??;
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let session = Arc::new(Session {
        conn: conn.clone(),
        stream_id,
        send: Arc::new(Mutex::new(send)),
        include_context_id: true,
    });
    let reject = |status: &str| {
        let session = session.clone();
        let status = status.to_string();
        async move {
            let _ = session
                .send
                .lock()
                .await
                .write_all(&h3_frame(
                    FRAME_HEADERS,
                    &qpack_encode(&[(":status".into(), status)]),
                ))
                .await;
        }
    };
    if header(":method") != "CONNECT" || header(":protocol") != "connect-ip" {
        reject("405").await;
        return Err(msg(format!(
            "masque-server {tag}: not a CONNECT-IP request"
        )));
    }
    if !path_matches(&options.path, &header(":path")) {
        reject("404").await;
        return Err(msg(format!(
            "masque-server {tag}: path does not match the configured template"
        )));
    }
    let username = match check_basic_auth(options, &header("authorization")) {
        Some(username) => username,
        None => {
            reject("401").await;
            return Err(msg(format!("masque-server {tag}: unauthorized")));
        }
    };
    session
        .send
        .lock()
        .await
        .write_all(&h3_frame(
            FRAME_HEADERS,
            &qpack_encode(&[
                (":status".into(), "200".into()),
                ("capsule-protocol".into(), "?1".into()),
            ]),
        ))
        .await
        .map_err(|e| msg(format!("masque-server write response: {e}")))?;
    let client_addresses = assign_client_addresses(options, addresses, &assigned, &username).await;
    session
        .write_capsules(&address_capsule(CAPSULE_ADDRESS_ASSIGN, &client_addresses))
        .await?;
    let local_routes = advertised_route_ranges(&options.advertise_routes);
    if let Some(routes) = &local_routes {
        session
            .write_capsules(&route_capsule_ranges(routes))
            .await?;
    }
    let client_ips: Vec<IpAddr> = client_addresses.iter().map(|(_, ip, _)| *ip).collect();
    let client_prefixes: Vec<(IpAddr, u8)> = client_addresses
        .iter()
        .map(|(_, ip, bits)| (*ip, *bits))
        .collect();
    let peer_routes: Arc<std::sync::Mutex<Option<Vec<RouteRange>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let sender: PacketSender = {
        let session = session.clone();
        Arc::new(move |packet: &[u8]| session.send_packet(packet))
    };
    let registered = Arc::new(ServerSession {
        client_addresses: client_prefixes.clone(),
        peer_routes: peer_routes.clone(),
        sender,
    });
    sessions.lock().await.push(registered.clone());
    let (packet_out_tx, packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    drop(packet_out_tx);
    let (capsule_tx, mut capsule_rx) = mpsc::channel::<CapsuleEvent>(64);
    let (closed_tx, _closed_rx) = mpsc::channel::<()>(4);
    // Inbound enforcement intercept: source/destination route
    // checks with synthesized ICMP errors back to the client.
    let (intercept_tx, mut intercept_rx) = mpsc::channel::<Vec<u8>>(1024);
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    {
        let session = session.clone();
        let peer_routes = peer_routes.clone();
        let gateway_addresses = addresses.to_vec();
        runtime::spawn_scoped(async move {
            let mut limiter = IcmpRateLimiter::new();
            while let Some(packet) = intercept_rx.recv().await {
                let verdict = {
                    let peer_routes = peer_routes.lock().unwrap();
                    server_inbound_verdict(
                        &packet,
                        &client_prefixes,
                        &peer_routes,
                        &local_routes,
                        &gateway_addresses,
                        mtu,
                    )
                };
                match verdict {
                    PacketVerdict::Forward => {
                        let _ = inner_tx.send(packet).await;
                    }
                    PacketVerdict::Drop => {}
                    PacketVerdict::Reject(kind) => {
                        let error_src = transport::stack::parse_ip(&packet).and_then(|parsed| {
                            gateway_addresses
                                .iter()
                                .map(|(ip, _)| *ip)
                                .find(|ip| ip.is_ipv6() == parsed.src.is_ipv6())
                        });
                        if let Some(error) = limiter.synthesize(&packet, error_src, kind) {
                            session.send_packet(&error);
                        }
                    }
                }
            }
        });
    }
    let pump_tasks = spawn_session_pumps(
        session.clone(),
        reader,
        intercept_tx,
        packet_out_rx,
        capsule_tx,
        closed_tx,
    );
    // Answer ADDRESS_REQUEST; track ROUTE_ADVERTISEMENT
    // (superseding sets; malformed aborts the session).
    let session_capsule = session.clone();
    let capsule_task = runtime::spawn_scoped(async move {
        while let Some(event) = capsule_rx.recv().await {
            match event {
                CapsuleEvent::AddressRequest(requested) => {
                    let reply: Vec<(u64, IpAddr, u8)> = requested
                        .iter()
                        .filter_map(|(request_id, ip, _)| {
                            client_addresses
                                .iter()
                                .find(|(_, assigned_ip, _)| assigned_ip == ip)
                                .map(|(_, assigned_ip, bits)| (*request_id, *assigned_ip, *bits))
                        })
                        .collect();
                    if !reply.is_empty() {
                        let _ = session_capsule
                            .write_capsules(&address_capsule(CAPSULE_ADDRESS_ASSIGN, &reply))
                            .await;
                    }
                }
                CapsuleEvent::Routes(Ok(routes)) => {
                    *peer_routes.lock().unwrap() = Some(routes);
                }
                CapsuleEvent::Routes(Err(_)) => {
                    session_capsule
                        .conn
                        .close(0u32.into(), b"malformed route advertisement");
                    break;
                }
                CapsuleEvent::AddressAssign(_) => {}
            }
        }
    });
    let _ = conn.closed().await;
    capsule_task.abort();
    for task in pump_tasks {
        task.abort();
    }
    sessions
        .lock()
        .await
        .retain(|session| !Arc::ptr_eq(session, &registered));
    let mut assigned = assigned.lock().await;
    for ip in &client_ips {
        assigned.remove(ip);
    }
    Ok(())
}

fn next_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4).wrapping_add(1)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6).wrapping_add(1)).into()),
    }
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    transport::tls::base64_decode(input)
}

fn apply_h2_tuning_client(builder: &mut h2::client::Builder, quic: &option::QuicOptions) {
    if let Some(window) = quic.stream_receive_window.filter(|w| *w > 0) {
        builder.initial_window_size(window.min(u32::MAX as u64) as u32);
    }
    if let Some(window) = quic.connection_receive_window.filter(|w| *w > 0) {
        builder.initial_connection_window_size(window.min(u32::MAX as u64) as u32);
    }
    if quic.max_concurrent_streams > 0 {
        builder.max_concurrent_streams(quic.max_concurrent_streams.min(u32::MAX as i64) as u32);
    }
}

fn apply_h2_tuning_server(builder: &mut h2::server::Builder, quic: &option::QuicOptions) {
    if let Some(window) = quic.stream_receive_window.filter(|w| *w > 0) {
        builder.initial_window_size(window.min(u32::MAX as u64) as u32);
    }
    if let Some(window) = quic.connection_receive_window.filter(|w| *w > 0) {
        builder.initial_connection_window_size(window.min(u32::MAX as u64) as u32);
    }
    if quic.max_concurrent_streams > 0 {
        builder.max_concurrent_streams(quic.max_concurrent_streams.min(u32::MAX as i64) as u32);
    }
}

/// HTTP/2 CONNECT-IP client (version 2; http2_connect_mode plain
/// for cf-connect-ip, extended otherwise). Capsule protocol over
/// the CONNECT stream DATA frames; datagrams as DATAGRAM capsules.
async fn connect_client_http2(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
) -> Result<ClientConnection, CoreError> {
    // HTTP/2 requires TLS (official); without it the attempt
    // fails and version fallback may try HTTP/1.1 plain.
    let mut tls = options
        .tls
        .clone()
        .filter(|tls| tls.enabled)
        .ok_or_else(|| msg(format!("masque-client endpoint {tag}: HTTP/2 requires TLS")))?;
    if tls.alpn.is_empty() {
        tls.alpn = vec!["h2".to_string()];
    }
    let target = common::Target {
        host: options.server.clone(),
        port: options.server_port,
        network: "tcp".into(),
        inbound: tag.clone(),
        meta: Default::default(),
    };
    let stream = engine
        .dial_detour(options.common.detour.as_deref(), &target)
        .await?;
    let tls_stream = transport::tls::tls_wrap(stream, &tls, &options.server).await?;
    let mut builder = h2::client::Builder::new();
    apply_h2_tuning_client(&mut builder, &options.quic);
    let (mut send_request, connection) = builder
        .handshake(tls_stream)
        .await
        .map_err(|e| msg(format!("masque-client h2: {e}")))?;
    let connection_task = runtime::spawn_scoped(async move {
        let _ = connection.await;
    });
    let plain = options.http2_connect_mode == "plain"
        || options.protocol == "cf-connect-ip"
        || options.warp.as_ref().is_some_and(|w| w.enabled);
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!(
            "https://{}:{}{}",
            options.server,
            options.server_port,
            expand_path(&options.path)
        ));
    if !plain {
        // Extended CONNECT :protocol pseudo-header via the h2
        // Protocol extension (http crate rejects pseudo names).
        request = request.extension(h2::ext::Protocol::from_static(
            if options.protocol.is_empty() {
                "connect-ip"
            } else {
                // Protocol::from_static needs &'static; leak is
                // bounded by config lifetime in practice, but use
                // the two known values instead.
                match options.protocol.as_str() {
                    "cf-connect-ip" => "cf-connect-ip",
                    _ => "connect-ip",
                }
            },
        ));
    }
    request = request.header("capsule-protocol", "?1");
    for (name, value) in &options.headers {
        request = request.header(name.as_str(), value.as_str());
    }
    if !options.username.is_empty() || !options.password.is_empty() {
        request = request.header(
            "authorization",
            format!(
                "Basic {}",
                base64_encode(format!("{}:{}", options.username, options.password).as_bytes())
            ),
        );
    }
    let request = request
        .body(())
        .map_err(|e| msg(format!("masque-client request: {e}")))?;
    let (response, mut send_stream) = send_request
        .send_request(request, false)
        .map_err(|e| msg(format!("masque-client h2 send: {e}")))?;
    let response = tokio::time::timeout(Duration::from_secs(15), response)
        .await
        .map_err(|_| msg("masque-client: response timeout"))?
        .map_err(|e| msg(format!("masque-client h2 response: {e}")))?;
    if response.status() != http::StatusCode::OK {
        return Err(msg(format!(
            "masque-client endpoint {tag}: unexpected status {}",
            response.status()
        )));
    }
    let mut recv_stream = response.into_body();
    let include_context_id = options.capsule_include_context_id.unwrap_or(true);
    let requested = parse_addresses(&options.address);
    if !requested.is_empty() && options.address_mode != "static" {
        let addresses: Vec<(u64, IpAddr, u8)> = requested
            .iter()
            .enumerate()
            .map(|(i, (ip, bits))| (i as u64, *ip, *bits))
            .collect();
        send_stream
            .send_data(
                bytes::Bytes::from(address_capsule(CAPSULE_ADDRESS_REQUEST, &addresses)),
                false,
            )
            .map_err(|e| msg(format!("masque-client capsule: {e}")))?;
    }
    if let Some(routes) = advertised_route_ranges(&options.advertise_routes) {
        send_stream
            .send_data(bytes::Bytes::from(route_capsule_ranges(&routes)), false)
            .map_err(|e| msg(format!("masque-client capsule: {e}")))?;
    }
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (inner_buffer_tx, inner_buffer_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (event_tx, mut event_rx) = mpsc::channel::<CapsuleEvent>(64);
    let (closed_tx, closed_rx) = mpsc::channel::<()>(4);
    // Outbound packets as DATAGRAM capsules.
    let closed_out = closed_tx.clone();
    let outbound_task = runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let mut payload = Vec::new();
            if include_context_id {
                put_varint(&mut payload, 0);
            }
            payload.extend_from_slice(&packet);
            if send_stream
                .send_data(
                    bytes::Bytes::from(capsule(CAPSULE_DATAGRAM, &payload)),
                    false,
                )
                .is_err()
            {
                let _ = closed_out.try_send(());
                break;
            }
        }
    });
    // Inbound capsules; ADDRESS_ASSIGN fills addresses when
    // needed, ROUTE_ADVERTISEMENT goes to the supervisor.
    let inbound_task = runtime::spawn_scoped(async move {
        let mut pending: Vec<u8> = Vec::new();
        while let Some(chunk) = recv_stream.data().await {
            let Ok(chunk) = chunk else { break };
            let _ = recv_stream.flow_control().release_capacity(chunk.len());
            pending.extend_from_slice(&chunk);
            for (capsule_type, payload) in drain_capsules(&mut pending) {
                if capsule_type == CAPSULE_DATAGRAM {
                    if include_context_id {
                        if let Some((context_id, used)) = get_varint(&payload) {
                            if context_id == 0 {
                                let _ = inner_buffer_tx.send(payload[used..].to_vec()).await;
                            }
                        }
                    } else {
                        let _ = inner_buffer_tx.send(payload).await;
                    }
                } else if let Some(event) = capsule_event(capsule_type, &payload) {
                    let _ = event_tx.send(event).await;
                }
            }
        }
        let _ = closed_tx.try_send(());
    });
    let mut addresses = requested;
    let mut initial_peer_routes = None;
    if addresses.is_empty() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while addresses.is_empty() && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, event_rx.recv()).await {
                Ok(Some(CapsuleEvent::AddressAssign(assigned))) => {
                    addresses.extend(assigned);
                }
                Ok(Some(CapsuleEvent::Routes(routes))) => {
                    initial_peer_routes = Some(routes?);
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    }
    if addresses.is_empty() {
        outbound_task.abort();
        inbound_task.abort();
        connection_task.abort();
        return Err(msg(format!(
            "masque-client endpoint {tag}: no address assigned (configure address or server assignment)"
        )));
    }
    Ok(ClientConnection {
        addresses,
        packet_tx: packet_out_tx,
        inbound_rx: inner_buffer_rx,
        event_rx,
        closed_rx,
        initial_peer_routes,
        tasks: vec![connection_task, outbound_task, inbound_task],
        close: None,
    })
}

// ---- HTTP/1.1 + HTTP/2 server, HTTP/1.1 client ----

fn capsule_datagram(packet: &[u8], include_context_id: bool) -> Vec<u8> {
    let mut payload = Vec::new();
    if include_context_id {
        put_varint(&mut payload, 0);
    }
    payload.extend_from_slice(packet);
    capsule(CAPSULE_DATAGRAM, &payload)
}

/// Drain complete capsules from `pending`.
fn drain_capsules(pending: &mut Vec<u8>) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some((capsule_type, used)) = get_varint(pending) {
        let Some((len, used2)) = get_varint(&pending[used..]) else {
            break;
        };
        let total = used + used2 + len as usize;
        if pending.len() < total {
            break;
        }
        out.push((capsule_type, pending[used + used2..total].to_vec()));
        pending.drain(..total);
    }
    out
}

async fn assign_client_addresses(
    options: &MasqueServerOptions,
    addresses: &[(IpAddr, u8)],
    assigned: &Arc<Mutex<HashSet<IpAddr>>>,
    username: &str,
) -> Vec<(u64, IpAddr, u8)> {
    // users[].address is the user's address pool
    // (option/vpn.go VPNServerUser, validated against the
    // server pools at parse); otherwise first-fit from the
    // server prefixes.
    let reserved: Vec<(IpAddr, u8)> = options
        .users
        .iter()
        .find(|user| user.username == username)
        .map(|user| parse_addresses(&user.address))
        .unwrap_or_default();
    let mut client_addresses = Vec::new();
    let mut assigned = assigned.lock().await;
    if !reserved.is_empty() {
        let gateways: Vec<IpAddr> = addresses.iter().map(|(gateway, _)| *gateway).collect();
        for prefix in &reserved {
            let Some(ip) = user_pool_candidate(*prefix, &assigned, &gateways) else {
                continue;
            };
            let bits = addresses
                .iter()
                .find(|(gateway, _)| gateway.is_ipv4() == ip.is_ipv4())
                .map(|(_, bits)| *bits)
                .unwrap_or(if ip.is_ipv6() { 128 } else { 32 });
            assigned.insert(ip);
            client_addresses.push((client_addresses.len() as u64, ip, bits));
        }
        return client_addresses;
    }
    for (index, (gateway, bits)) in addresses.iter().enumerate() {
        let mut candidate = next_ip(*gateway);
        while assigned.contains(&candidate) || addresses.iter().any(|(ip, _)| *ip == candidate) {
            candidate = next_ip(candidate);
        }
        assigned.insert(candidate);
        client_addresses.push((index as u64, candidate, *bits));
    }
    client_addresses
}

/// Authenticated username, or None when auth fails / no users
/// configured (empty username means anonymous).
fn check_basic_auth(options: &MasqueServerOptions, auth: &str) -> Option<String> {
    if options.users.is_empty() {
        return Some(String::new());
    }
    let credentials = auth
        .strip_prefix("Basic ")
        .and_then(base64_decode)
        .and_then(|decoded| String::from_utf8(decoded).ok())?;
    options
        .users
        .iter()
        .find(|user| credentials == format!("{}:{}", user.username, user.password))
        .map(|user| user.username.clone())
}

/// Register a TCP (h1/h2) session and pump inbound capsules
/// until `inbound` closes. `capsule_out` carries raw capsule
/// bytes to the writer task.
#[allow(clippy::too_many_arguments)]
async fn serve_tcp_session(
    options: &MasqueServerOptions,
    username: &str,
    addresses: &[(IpAddr, u8)],
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: SessionRegistry,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
    capsule_out: mpsc::Sender<Vec<u8>>,
    mut inbound: mpsc::Receiver<Vec<u8>>,
) {
    let client_addresses = assign_client_addresses(options, addresses, &assigned, username).await;
    let _ = capsule_out
        .send(address_capsule(CAPSULE_ADDRESS_ASSIGN, &client_addresses))
        .await;
    let local_routes = advertised_route_ranges(&options.advertise_routes);
    if let Some(routes) = &local_routes {
        let _ = capsule_out.send(route_capsule_ranges(routes)).await;
    }
    let client_ips: Vec<IpAddr> = client_addresses.iter().map(|(_, ip, _)| *ip).collect();
    let client_prefixes: Vec<(IpAddr, u8)> = client_addresses
        .iter()
        .map(|(_, ip, bits)| (*ip, *bits))
        .collect();
    let peer_routes: Arc<std::sync::Mutex<Option<Vec<RouteRange>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let sender: PacketSender = {
        let capsule_out = capsule_out.clone();
        Arc::new(move |packet: &[u8]| {
            let _ = capsule_out.try_send(capsule_datagram(packet, true));
        })
    };
    let registered = Arc::new(ServerSession {
        client_addresses: client_prefixes.clone(),
        peer_routes: peer_routes.clone(),
        sender,
    });
    sessions.lock().await.push(registered.clone());
    let mtu = if options.common.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.common.mtu as usize
    };
    let mut limiter = IcmpRateLimiter::new();
    let mut pending: Vec<u8> = Vec::new();
    'session: while let Some(chunk) = inbound.recv().await {
        pending.extend_from_slice(&chunk);
        for (capsule_type, payload) in drain_capsules(&mut pending) {
            match capsule_type {
                CAPSULE_DATAGRAM => {
                    if let Some((context_id, used)) = get_varint(&payload) {
                        if context_id == 0 {
                            let packet = payload[used..].to_vec();
                            let verdict = {
                                let peer_routes = peer_routes.lock().unwrap();
                                server_inbound_verdict(
                                    &packet,
                                    &client_prefixes,
                                    &peer_routes,
                                    &local_routes,
                                    addresses,
                                    mtu,
                                )
                            };
                            match verdict {
                                PacketVerdict::Forward => {
                                    let _ = inner_tx.send(packet).await;
                                }
                                PacketVerdict::Drop => {}
                                PacketVerdict::Reject(kind) => {
                                    let error_src =
                                        transport::stack::parse_ip(&packet).and_then(|parsed| {
                                            addresses
                                                .iter()
                                                .map(|(ip, _)| *ip)
                                                .find(|ip| ip.is_ipv6() == parsed.src.is_ipv6())
                                        });
                                    if let Some(error) =
                                        limiter.synthesize(&packet, error_src, kind)
                                    {
                                        let _ =
                                            capsule_out.try_send(capsule_datagram(&error, true));
                                    }
                                }
                            }
                        }
                    }
                }
                CAPSULE_ADDRESS_REQUEST => {
                    if let Ok(requested) = parse_address_capsule(&payload) {
                        let reply: Vec<(u64, IpAddr, u8)> = requested
                            .iter()
                            .filter_map(|(request_id, ip, _)| {
                                client_addresses
                                    .iter()
                                    .find(|(_, assigned_ip, _)| assigned_ip == ip)
                                    .map(|(_, assigned_ip, bits)| {
                                        (*request_id, *assigned_ip, *bits)
                                    })
                            })
                            .collect();
                        if !reply.is_empty() {
                            let _ = capsule_out
                                .send(address_capsule(CAPSULE_ADDRESS_ASSIGN, &reply))
                                .await;
                        }
                    }
                }
                CAPSULE_ROUTE_ADVERTISEMENT => match parse_route_capsule(&payload) {
                    Ok(routes) => {
                        *peer_routes.lock().unwrap() = Some(routes);
                    }
                    // Malformed advertisement aborts the
                    // request stream (RFC 9484 §4.7.3).
                    Err(_) => break 'session,
                },
                _ => {}
            }
        }
    }
    sessions
        .lock()
        .await
        .retain(|session| !Arc::ptr_eq(session, &registered));
    let mut assigned = assigned.lock().await;
    for ip in &client_ips {
        assigned.remove(ip);
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_tcp_connection(
    tag: String,
    options: MasqueServerOptions,
    addresses: Vec<(IpAddr, u8)>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    tcp: tokio::net::TcpStream,
    inner_tx: mpsc::Sender<Vec<u8>>,
    sessions: SessionRegistry,
    assigned: Arc<Mutex<HashSet<IpAddr>>>,
) -> Result<(), CoreError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // No TLS configured: plain HTTP/1.1 only.
    let (mut tls_stream, alpn): (common::BoxStream, Vec<u8>) = match tls_config {
        Some(tls_config) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);
            let stream = acceptor
                .accept(tcp)
                .await
                .map_err(|e| msg(format!("masque-server tls: {e}")))?;
            let alpn = stream
                .get_ref()
                .1
                .alpn_protocol()
                .map(|p| p.to_vec())
                .unwrap_or_default();
            (Box::pin(stream), alpn)
        }
        None => (Box::pin(tcp), Vec::new()),
    };
    if alpn == b"h2" {
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        apply_h2_tuning_server(&mut builder, &options.quic);
        let mut connection = builder
            .handshake(tls_stream)
            .await
            .map_err(|e| msg(format!("masque-server h2: {e}")))?;
        while let Some(request) = connection.accept().await {
            let (request, mut respond) =
                request.map_err(|e| msg(format!("masque-server h2 accept: {e}")))?;
            let protocol_ok = request
                .extensions()
                .get::<h2::ext::Protocol>()
                .is_none_or(|p| p.as_str() == "connect-ip");
            let auth = request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            if request.method() != http::Method::CONNECT || !protocol_ok {
                let response = http::Response::builder().status(405).body(()).unwrap();
                let _ = respond.send_response(response, true);
                continue;
            }
            if !path_matches(
                &options.path,
                request.uri().path_and_query().map_or("", |pq| pq.as_str()),
            ) {
                let response = http::Response::builder().status(404).body(()).unwrap();
                let _ = respond.send_response(response, true);
                continue;
            }
            let Some(username) = check_basic_auth(&options, &auth) else {
                let response = http::Response::builder().status(401).body(()).unwrap();
                let _ = respond.send_response(response, true);
                continue;
            };
            let response = http::Response::builder()
                .status(200)
                .header("capsule-protocol", "?1")
                .body(())
                .unwrap();
            let mut send_stream = respond
                .send_response(response, false)
                .map_err(|e| msg(format!("masque-server h2 response: {e}")))?;
            let mut body = request.into_body();
            let (capsule_out_tx, mut capsule_out_rx) = mpsc::channel::<Vec<u8>>(1024);
            runtime::spawn_scoped(async move {
                while let Some(data) = capsule_out_rx.recv().await {
                    if send_stream
                        .send_data(bytes::Bytes::from(data), false)
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(1024);
            runtime::spawn_scoped(async move {
                while let Some(chunk) = body.data().await {
                    let Ok(chunk) = chunk else { break };
                    let _ = body.flow_control().release_capacity(chunk.len());
                    if inbound_tx.send(chunk.to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            // Spawn the session: the h2 connection must keep
            // being polled in accept() to drive frames, or the
            // response/capsules never flush.
            let options = options.clone();
            let addresses = addresses.clone();
            let inner_tx = inner_tx.clone();
            let sessions = sessions.clone();
            let assigned = assigned.clone();
            runtime::spawn_scoped(async move {
                serve_tcp_session(
                    &options,
                    &username,
                    &addresses,
                    inner_tx,
                    sessions,
                    assigned,
                    capsule_out_tx,
                    inbound_rx,
                )
                .await;
            });
        }
        return Ok(());
    }
    // HTTP/1.1 upgrade (RFC 9484 §3.3 style): CONNECT with
    // Upgrade: connect-ip, answer 101, then capsule stream.
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = tls_stream
            .read(&mut chunk)
            .await
            .map_err(|e| msg(format!("masque-server read: {e}")))?;
        if n == 0 {
            return Err(msg(format!("masque-server {tag}: empty request")));
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if head.len() > 64 * 1024 {
            return Err(msg(format!("masque-server {tag}: request head too large")));
        }
    };
    let head_text = String::from_utf8_lossy(&head[..head_end]).into_owned();
    let mut lines = head_text.lines();
    let request_line = lines.next().unwrap_or_default().to_string();
    let mut auth = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                auth = value.trim().to_string();
            }
        }
    }
    if !request_line.starts_with("CONNECT ") {
        let _ = tls_stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(msg(format!("masque-server {tag}: not a CONNECT request")));
    }
    let request_path = request_line.split_whitespace().nth(1).unwrap_or_default();
    if !path_matches(&options.path, request_path) {
        let _ = tls_stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(msg(format!(
            "masque-server {tag}: path does not match the configured template"
        )));
    }
    let Some(username) = check_basic_auth(&options, &auth) else {
        let _ = tls_stream
            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(msg(format!("masque-server {tag}: unauthorized")));
    };
    tls_stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n",
        )
        .await
        .map_err(|e| msg(format!("masque-server write: {e}")))?;
    let leftover = head[head_end..].to_vec();
    let (mut read_half, mut write_half) = tokio::io::split(tls_stream);
    let (capsule_out_tx, mut capsule_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    runtime::spawn_scoped(async move {
        while let Some(data) = capsule_out_rx.recv().await {
            if write_half.write_all(&data).await.is_err() {
                break;
            }
        }
    });
    let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(1024);
    runtime::spawn_scoped(async move {
        if !leftover.is_empty() && inbound_tx.send(leftover).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; 16384];
        loop {
            match read_half.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if inbound_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    serve_tcp_session(
        &options,
        &username,
        &addresses,
        inner_tx,
        sessions,
        assigned,
        capsule_out_tx,
        inbound_rx,
    )
    .await;
    Ok(())
}

/// HTTP/1.1 CONNECT-IP client (version 1): CONNECT upgrade,
/// capsule protocol over the raw stream.
async fn connect_client_http1(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: MasqueClientOptions,
) -> Result<ClientConnection, CoreError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let target = common::Target {
        host: options.server.clone(),
        port: options.server_port,
        network: "tcp".into(),
        inbound: tag.clone(),
        meta: Default::default(),
    };
    let stream = engine
        .dial_detour(options.common.detour.as_deref(), &target)
        .await?;
    // Plain HTTP/1.1 when TLS is not configured/enabled.
    let mut tls_stream: common::BoxStream = match options.tls.clone().filter(|tls| tls.enabled) {
        Some(mut tls) => {
            if tls.alpn.is_empty() {
                tls.alpn = vec!["http/1.1".to_string()];
            }
            transport::tls::tls_wrap(stream, &tls, &options.server).await?
        }
        None => stream,
    };
    let protocol = if options.protocol.is_empty() {
        "connect-ip"
    } else {
        &options.protocol
    };
    let mut request = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: Upgrade\r\nUpgrade: {protocol}\r\nCapsule-Protocol: ?1\r\n",
        expand_path(&options.path),
        options.server,
        options.server_port
    );
    if !options.username.is_empty() || !options.password.is_empty() {
        request.push_str(&format!(
            "Authorization: Basic {}\r\n",
            base64_encode(format!("{}:{}", options.username, options.password).as_bytes())
        ));
    }
    for (name, value) in &options.headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    tls_stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| msg(format!("masque-client write request: {e}")))?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let n = tls_stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(msg("masque-client: empty response"));
            }
            head.extend_from_slice(&chunk[..n]);
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, CoreError>(pos + 4);
            }
            if head.len() > 64 * 1024 {
                return Err(msg("masque-client: response head too large"));
            }
        }
    })
    .await
    .map_err(|_| msg("masque-client: response timeout"))??;
    let status_line = String::from_utf8_lossy(&head[..head_end])
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    if !status_line.contains(" 101") && !status_line.contains(" 200") {
        return Err(msg(format!(
            "masque-client endpoint {tag}: unexpected status: {status_line}"
        )));
    }
    let leftover = head[head_end..].to_vec();
    let include_context_id = options.capsule_include_context_id.unwrap_or(true);
    let requested = parse_addresses(&options.address);
    let (mut read_half, mut write_half) = tokio::io::split(tls_stream);
    if !requested.is_empty() && options.address_mode != "static" {
        let addresses: Vec<(u64, IpAddr, u8)> = requested
            .iter()
            .enumerate()
            .map(|(i, (ip, bits))| (i as u64, *ip, *bits))
            .collect();
        write_half
            .write_all(&address_capsule(CAPSULE_ADDRESS_REQUEST, &addresses))
            .await
            .map_err(|e| msg(format!("masque-client capsule: {e}")))?;
    }
    if let Some(routes) = advertised_route_ranges(&options.advertise_routes) {
        write_half
            .write_all(&route_capsule_ranges(&routes))
            .await
            .map_err(|e| msg(format!("masque-client capsule: {e}")))?;
    }
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (closed_tx, closed_rx) = mpsc::channel::<()>(4);
    let closed_out = closed_tx.clone();
    let outbound_task = runtime::spawn_scoped(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            if write_half
                .write_all(&capsule_datagram(&packet, include_context_id))
                .await
                .is_err()
            {
                let _ = closed_out.try_send(());
                break;
            }
        }
    });
    let (inner_buffer_tx, inner_buffer_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (event_tx, mut event_rx) = mpsc::channel::<CapsuleEvent>(64);
    let inbound_task = runtime::spawn_scoped(async move {
        let mut pending = leftover;
        let mut buf = vec![0u8; 16384];
        'read: loop {
            for (capsule_type, payload) in drain_capsules(&mut pending) {
                if capsule_type == CAPSULE_DATAGRAM {
                    if include_context_id {
                        if let Some((context_id, used)) = get_varint(&payload) {
                            if context_id == 0 {
                                let _ = inner_buffer_tx.send(payload[used..].to_vec()).await;
                            }
                        }
                    } else {
                        let _ = inner_buffer_tx.send(payload).await;
                    }
                } else if let Some(event) = capsule_event(capsule_type, &payload) {
                    let _ = event_tx.send(event).await;
                }
            }
            match read_half.read(&mut buf).await {
                Ok(0) | Err(_) => break 'read,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
            }
        }
        let _ = closed_tx.try_send(());
    });
    let mut addresses = requested;
    let mut initial_peer_routes = None;
    if addresses.is_empty() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while addresses.is_empty() && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, event_rx.recv()).await {
                Ok(Some(CapsuleEvent::AddressAssign(assigned))) => {
                    addresses.extend(assigned);
                }
                Ok(Some(CapsuleEvent::Routes(routes))) => {
                    initial_peer_routes = Some(routes?);
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    }
    if addresses.is_empty() {
        outbound_task.abort();
        inbound_task.abort();
        return Err(msg(format!(
            "masque-client endpoint {tag}: no address assigned (configure address or server assignment)"
        )));
    }
    Ok(ClientConnection {
        addresses,
        packet_tx: packet_out_tx,
        inbound_rx: inner_buffer_rx,
        event_rx,
        closed_rx,
        initial_peer_routes,
        tasks: vec![outbound_task, inbound_task],
        close: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_roundtrip() {
        let headers = vec![
            (":method".to_string(), "CONNECT".to_string()),
            (":protocol".to_string(), "connect-ip".to_string()),
            (":scheme".to_string(), "https".to_string()),
            (":authority".to_string(), "example.com:443".to_string()),
            (
                ":path".to_string(),
                "/.well-known/masque/ip/*/*/".to_string(),
            ),
            ("capsule-protocol".to_string(), "?1".to_string()),
            (
                "authorization".to_string(),
                "Basic YWxpY2U6c2VjcmV0".to_string(),
            ),
        ];
        let encoded = qpack_encode(&headers);
        assert_eq!(
            transport::qpack::QpackDecoder::new()
                .decode(&encoded, None)
                .unwrap(),
            headers
        );
        // :status 200 is static index 25 (indexed form).
        let decoded = transport::qpack::QpackDecoder::new()
            .decode(&[0x00, 0x00, 0xc0 | 25], None)
            .unwrap();
        assert_eq!(decoded, vec![(":status".to_string(), "200".to_string())]);
    }

    #[test]
    fn server_path_template_match() {
        // Default template: {target}/{ipproto} are segment
        // wildcards, expanded `*` from our own client too.
        assert!(path_matches("", "/.well-known/masque/ip/*/*/"));
        assert!(path_matches("", "/.well-known/masque/ip/1.2.3.4/17/"));
        assert!(!path_matches("", "/other/ip/*/*/"));
        assert!(!path_matches("", "/.well-known/masque/ip/*/"));
        assert!(!path_matches("", "/.well-known/masque/ip//17/"));
        assert!(path_matches("/custom/{target}/", "/custom/example/"));
        assert!(!path_matches("/custom/{target}/", "/custom/a/b/"));
        assert!(path_matches("/fixed", "/fixed?x=1"));
        assert!(!path_matches("/fixed", "/fixed/"));
    }

    #[test]
    fn capsule_roundtrip() {
        let addresses = vec![
            (0u64, "10.9.0.2".parse::<IpAddr>().unwrap(), 24u8),
            (1u64, "fd00::2".parse::<IpAddr>().unwrap(), 64u8),
        ];
        let encoded = address_capsule(CAPSULE_ADDRESS_ASSIGN, &addresses);
        let (capsule_type, used) = get_varint(&encoded).unwrap();
        assert_eq!(capsule_type, CAPSULE_ADDRESS_ASSIGN);
        let (len, used2) = get_varint(&encoded[used..]).unwrap();
        let payload = &encoded[used + used2..used + used2 + len as usize];
        assert_eq!(parse_address_capsule(payload).unwrap(), addresses);
    }

    #[test]
    fn varint_roundtrip() {
        for value in [
            0u64,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            u64::MAX >> 2,
        ] {
            let mut buf = Vec::new();
            put_varint(&mut buf, value);
            assert_eq!(get_varint(&buf), Some((value, buf.len())));
        }
    }
    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn udp(src: &str, dst: &str) -> Vec<u8> {
        common::build_udp_packet(ip(src), 12345, ip(dst), 53, b"hello")
    }

    #[test]
    fn reconnect_backoff_doubles_caps_and_resets_after_stable() {
        let mut backoff = ReconnectBackoff::new();
        // Consecutive connect failures: 1,2,4,8,16,30,30.
        let delays: Vec<u64> = (0..7).map(|_| backoff.next_delay(None).as_secs()).collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 16, 30, 30]);
        // A short-lived session keeps the sequence going.
        assert_eq!(
            backoff.next_delay(Some(Duration::from_secs(2))),
            Duration::from_secs(30)
        );
        // A stable session resets to the base delay.
        assert_eq!(
            backoff.next_delay(Some(Duration::from_secs(30))),
            Duration::from_secs(1)
        );
        assert_eq!(backoff.next_delay(None), Duration::from_secs(2));
    }

    #[test]
    fn route_advertisement_parse_validate_and_supersede() {
        // Normalized sender side: sorted + merged, capsule
        // round-trips through the validating parser.
        let routes = advertised_route_ranges(&[
            "10.0.0.0/25".into(),
            "10.0.0.128/25".into(),
            "fd00::/64".into(),
        ])
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].start, ip("10.0.0.0"));
        assert_eq!(routes[0].end, ip("10.0.0.255"));
        let encoded = route_capsule_ranges(&routes);
        let (capsule_type, used) = get_varint(&encoded).unwrap();
        assert_eq!(capsule_type, CAPSULE_ROUTE_ADVERTISEMENT);
        let (len, used2) = get_varint(&encoded[used..]).unwrap();
        let payload = &encoded[used + used2..used + used2 + len as usize];
        assert_eq!(parse_route_capsule(payload).unwrap(), routes);
        // Empty advertisement withdraws everything.
        assert_eq!(parse_route_capsule(&[]).unwrap(), vec![]);
        // Out-of-order ranges are malformed (abort).
        let out_of_order = route_capsule(&[
            (ip("10.0.1.0"), ip("10.0.1.255"), 0),
            (ip("10.0.0.0"), ip("10.0.0.255"), 0),
        ]);
        let (len, used2) = {
            let (_, used) = get_varint(&out_of_order).unwrap();
            let (len, used2) = get_varint(&out_of_order[used..]).unwrap();
            (len, used + used2)
        };
        assert!(parse_route_capsule(&out_of_order[used2..used2 + len as usize]).is_err());
        // Protocol-0 overlapping a protocol range is malformed.
        let overlap = route_capsule(&[
            (ip("10.0.0.0"), ip("10.0.0.255"), 0),
            (ip("10.0.0.0"), ip("10.0.0.255"), 17),
        ]);
        let (_, used) = get_varint(&overlap).unwrap();
        let (len, used2) = get_varint(&overlap[used..]).unwrap();
        assert!(parse_route_capsule(&overlap[used + used2..used + used2 + len as usize]).is_err());
        // Start after end / bad version are malformed.
        assert!(parse_route_capsule(&[4, 10, 0, 0, 9, 10, 0, 0, 1, 0]).is_err());
        assert!(parse_route_capsule(&[5, 0, 0]).is_err());
    }

    #[test]
    fn route_advertisement_enforcement_verdicts() {
        let local = vec![(ip("10.9.0.2"), 24)];
        let peer_routes = advertised_route_ranges(&["192.168.0.0/16".into()]);
        // Never advertised: unrestricted (WARP-style peer).
        assert_eq!(
            client_outbound_verdict(&udp("10.9.0.2", "8.8.8.8"), &local, &None, &None, 1280),
            PacketVerdict::Forward
        );
        // Advertised split tunnel: inside forwards, outside is
        // rejected for ICMP synthesis.
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &local,
                &None,
                &peer_routes,
                1280
            ),
            PacketVerdict::Forward
        );
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "8.8.8.8"),
                &local,
                &None,
                &peer_routes,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::AdminProhibited)
        );
        // Withdrawn (empty) advertisement rejects everything.
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &local,
                &None,
                &Some(vec![]),
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::AdminProhibited)
        );
        // Spoofed source and oversize packets.
        assert_eq!(
            client_outbound_verdict(
                &udp("10.8.0.2", "192.168.1.1"),
                &local,
                &None,
                &peer_routes,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::InvalidSource)
        );
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &local,
                &None,
                &peer_routes,
                32
            ),
            PacketVerdict::Reject(IcmpErrorKind::PacketTooBig(32))
        );
        // Protocol-scoped range: UDP allowed, TCP rejected,
        // ICMP always allowed inside the range.
        let scoped = Some(vec![RouteRange {
            start: ip("192.168.0.0"),
            end: ip("192.168.255.255"),
            protocol: 17,
        }]);
        assert_eq!(
            client_outbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &local,
                &None,
                &scoped,
                1280
            ),
            PacketVerdict::Forward
        );
        let icmp =
            common::build_icmp_echo_packet(ip("10.9.0.2"), ip("192.168.1.1"), 1, 1, b"x", false);
        assert_eq!(
            client_outbound_verdict(&icmp, &local, &None, &scoped, 1280),
            PacketVerdict::Forward
        );
        // Client inbound: only assigned/advertised destinations.
        assert_eq!(
            client_inbound_verdict(&udp("192.168.1.1", "10.9.0.2"), &local, &None, 1280),
            PacketVerdict::Forward
        );
        assert_eq!(
            client_inbound_verdict(&udp("192.168.1.1", "10.9.0.99"), &local, &None, 1280),
            // Inside the assigned /24 prefix: allowed.
            PacketVerdict::Forward
        );
        assert_eq!(
            client_inbound_verdict(&udp("192.168.1.1", "172.16.0.5"), &local, &None, 1280),
            PacketVerdict::Reject(IcmpErrorKind::AdminProhibited)
        );
        // Server inbound: assigned source + advertised dst, or
        // gateway dst; spoofed source / unadvertised dst reject.
        let client = vec![(ip("10.9.0.2"), 24)];
        let gateway = vec![(ip("10.9.0.1"), 24)];
        let server_routes = advertised_route_ranges(&["192.168.0.0/16".into()]);
        assert_eq!(
            server_inbound_verdict(
                &udp("10.9.0.2", "192.168.1.1"),
                &client,
                &None,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Forward
        );
        assert_eq!(
            server_inbound_verdict(
                &udp("10.9.0.2", "10.9.0.1"),
                &client,
                &None,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Forward
        );
        assert_eq!(
            server_inbound_verdict(
                &udp("10.9.0.2", "8.8.8.8"),
                &client,
                &None,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::AdminProhibited)
        );
        assert_eq!(
            server_inbound_verdict(
                &udp("172.16.0.2", "192.168.1.1"),
                &client,
                &None,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Reject(IcmpErrorKind::InvalidSource)
        );
        // Client-advertised source subnet (site-to-site) is a
        // valid source even though it is not the assigned IP.
        let client_routes = advertised_route_ranges(&["172.16.0.0/12".into()]);
        assert_eq!(
            server_inbound_verdict(
                &udp("172.16.0.2", "192.168.1.1"),
                &client,
                &client_routes,
                &server_routes,
                &gateway,
                1280
            ),
            PacketVerdict::Forward
        );
    }

    #[test]
    fn icmp_error_synthesis_v4_v6_and_guards() {
        // IPv4 admin-prohibited: type 3 code 13, src = gateway,
        // dst = original source, quotes header + 8 bytes.
        let original = udp("10.9.0.2", "8.8.8.8");
        let error = synthesize_icmp_error(
            &original,
            Some(ip("10.9.0.1")),
            IcmpErrorKind::AdminProhibited,
        )
        .unwrap();
        let parsed = transport::stack::parse_ip(&error).unwrap();
        assert_eq!(parsed.src, ip("10.9.0.1"));
        assert_eq!(parsed.dst, ip("10.9.0.2"));
        assert_eq!(parsed.protocol, transport::stack::PROTO_ICMPV4);
        let payload = &error[parsed.payload_offset..];
        assert_eq!((payload[0], payload[1]), (3, 13));
        assert_eq!(&payload[8..], &original[..28]);
        // IPv4 packet-too-big carries the next-hop MTU.
        let error =
            synthesize_icmp_error(&original, None, IcmpErrorKind::PacketTooBig(1280)).unwrap();
        let parsed = transport::stack::parse_ip(&error).unwrap();
        assert_eq!(parsed.src, ip("8.8.8.8"));
        let payload = &error[parsed.payload_offset..];
        assert_eq!((payload[0], payload[1]), (3, 4));
        assert_eq!(u16::from_be_bytes([payload[6], payload[7]]), 1280);
        // IPv6 no-route / invalid-source / packet-too-big.
        let original6 = udp("fd00::2", "2001:db8::1");
        for (kind, want) in [
            (IcmpErrorKind::NoRoute, (1, 0)),
            (IcmpErrorKind::AdminProhibited, (1, 1)),
            (IcmpErrorKind::InvalidSource, (1, 5)),
            (IcmpErrorKind::PacketTooBig(1280), (2, 0)),
        ] {
            let error = synthesize_icmp_error(&original6, Some(ip("fd00::1")), kind).unwrap();
            let parsed = transport::stack::parse_ip(&error).unwrap();
            assert_eq!(parsed.src, ip("fd00::1"));
            assert_eq!(parsed.dst, ip("fd00::2"));
            assert_eq!(parsed.protocol, transport::stack::PROTO_ICMPV6);
            let payload = &error[parsed.payload_offset..];
            assert_eq!((payload[0], payload[1]), want);
            if kind == IcmpErrorKind::PacketTooBig(1280) {
                assert_eq!(
                    u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
                    1280
                );
            }
        }
        // Never error-on-error, never for multicast/unspecified.
        let icmp_error = synthesize_icmp_error(&original, None, IcmpErrorKind::NoRoute).unwrap();
        assert!(synthesize_icmp_error(&icmp_error, None, IcmpErrorKind::NoRoute).is_none());
        assert!(
            synthesize_icmp_error(&udp("10.9.0.2", "224.0.0.1"), None, IcmpErrorKind::NoRoute)
                .is_none()
        );
        assert!(
            synthesize_icmp_error(&udp("0.0.0.0", "8.8.8.8"), None, IcmpErrorKind::NoRoute)
                .is_none()
        );
        assert!(synthesize_icmp_error(&[0x45, 0], None, IcmpErrorKind::NoRoute).is_none());
    }

    #[test]
    fn icmp_error_rate_limit() {
        let mut limiter = IcmpRateLimiter::new();
        let start = Instant::now();
        for _ in 0..20 {
            assert!(limiter.allow(start));
        }
        assert!(!limiter.allow(start));
        // Next window allows again.
        assert!(limiter.allow(start + Duration::from_secs(1)));
    }
}
