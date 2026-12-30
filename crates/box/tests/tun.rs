//! TUN inbound tests over the in-memory packet channel.
//!
//! Packet construction/parsing helpers below validate lengths,
//! IHL / TCP data-offset (variable-length headers incl. IP and
//! TCP options), IP total/payload length and checksums, and
//! never index unchecked: a malformed packet parses to `None`,
//! it does not panic the test.

use singbox::tun::{PacketChannel, PacketQueue, TunHandle, TunStats};
use singbox::Engine;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const PROTO_ICMPV4: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;

// ----------------------------------------------------------------
// Checksums (RFC 1071) and packet builders
// ----------------------------------------------------------------

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Checksum over a pseudo-header + transport segment. With the
/// segment's checksum field zeroed this computes the value to
/// store; with it filled in, a valid segment yields 0.
fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::new();
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&[0, protocol]);
            pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
        }
        _ => panic!("address family mismatch: {src} -> {dst}"),
    }
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

fn ipv4_packet_with_options(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    payload: &[u8],
    options: &[u8],
) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0, "IP options must be 4-byte padded");
    let header_len = 20 + options.len();
    let total = header_len + payload.len();
    let mut packet = Vec::with_capacity(total);
    packet.push(0x40 | (header_len / 4) as u8);
    packet.push(0);
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0x40, 0, 64, protocol, 0, 0]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(options);
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    ipv4_packet_with_options(src, dst, protocol, payload, &[])
}

fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(40 + payload.len());
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[next_header, 64]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(payload);
    packet
}

fn ip_packet(src: IpAddr, dst: IpAddr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => ipv4_packet(src, dst, protocol, payload),
        (IpAddr::V6(src), IpAddr::V6(dst)) => ipv6_packet(src, dst, protocol, payload),
        _ => panic!("address family mismatch: {src} -> {dst}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_segment_with_options(
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    tcp_options: &[u8],
    ip_options: &[u8],
) -> Vec<u8> {
    assert_eq!(
        tcp_options.len() % 4,
        0,
        "TCP options must be 4-byte padded"
    );
    let header_len = 20 + tcp_options.len();
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.push(((header_len / 4) as u8) << 4);
    segment.push(flags);
    segment.extend_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]);
    segment.extend_from_slice(tcp_options);
    segment.extend_from_slice(payload);
    let sum = transport_checksum(src, dst, PROTO_TCP, &segment);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            ipv4_packet_with_options(src, dst, PROTO_TCP, &segment, ip_options)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            assert!(ip_options.is_empty(), "IPv6 has no header options");
            ipv6_packet(src, dst, PROTO_TCP, &segment)
        }
        _ => panic!("address family mismatch: {src} -> {dst}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_segment_ip(
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_segment_with_options(
        src,
        src_port,
        dst,
        dst_port,
        seq,
        ack,
        flags,
        payload,
        &[],
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn tcp_segment(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_segment_ip(
        src.into(),
        src_port,
        dst.into(),
        dst_port,
        seq,
        ack,
        flags,
        payload,
    )
}

fn udp_packet(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    segment.extend_from_slice(&[0, 0]);
    segment.extend_from_slice(payload);
    let sum = transport_checksum(src, dst, PROTO_UDP, &segment);
    // A computed zero is transmitted as all-ones (RFC 768).
    let sum = if sum == 0 { 0xffff } else { sum };
    segment[6..8].copy_from_slice(&sum.to_be_bytes());
    ip_packet(src, dst, PROTO_UDP, &segment)
}

fn icmp_echo_packet(src: IpAddr, dst: IpAddr, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let (protocol, kind) = match src {
        IpAddr::V4(_) => (PROTO_ICMPV4, 8),
        IpAddr::V6(_) => (PROTO_ICMPV6, 128),
    };
    let mut message = vec![kind, 0, 0, 0];
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&seq.to_be_bytes());
    message.extend_from_slice(payload);
    let sum = match src {
        IpAddr::V4(_) => checksum(&message),
        IpAddr::V6(_) => transport_checksum(src, dst, protocol, &message),
    };
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    ip_packet(src, dst, protocol, &message)
}

// ----------------------------------------------------------------
// Packet parsers: every length/offset/checksum validated, no
// unchecked indexing, variable-length headers supported.
// ----------------------------------------------------------------

struct IpView {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    payload: Vec<u8>,
}

fn parse_ip_packet(packet: &[u8]) -> Option<IpView> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let header_len = (packet[0] & 0x0f) as usize * 4;
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if header_len < 20 || total_len < header_len || total_len > packet.len() {
                return None;
            }
            if checksum(&packet[..header_len]) != 0 {
                return None;
            }
            Some(IpView {
                src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]).into(),
                dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]).into(),
                protocol: packet[9],
                payload: packet[header_len..total_len].to_vec(),
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if 40 + payload_len > packet.len() {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            Some(IpView {
                src: Ipv6Addr::from(src).into(),
                dst: Ipv6Addr::from(dst).into(),
                protocol: packet[6],
                payload: packet[40..40 + payload_len].to_vec(),
            })
        }
        _ => None,
    }
}

struct TcpView {
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn parse_tcp(packet: &[u8]) -> Option<TcpView> {
    let ip = parse_ip_packet(packet)?;
    let segment = &ip.payload;
    if ip.protocol != PROTO_TCP || segment.len() < 20 {
        return None;
    }
    let data_offset = (segment[12] >> 4) as usize * 4;
    if data_offset < 20 || data_offset > segment.len() {
        return None;
    }
    if transport_checksum(ip.src, ip.dst, PROTO_TCP, segment) != 0 {
        return None;
    }
    Some(TcpView {
        src: ip.src,
        dst: ip.dst,
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
        flags: segment[13],
        payload: segment[data_offset..].to_vec(),
    })
}

struct UdpView {
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
}

fn parse_udp(packet: &[u8]) -> Option<UdpView> {
    let ip = parse_ip_packet(packet)?;
    let segment = &ip.payload;
    if ip.protocol != PROTO_UDP || segment.len() < 8 {
        return None;
    }
    let length = u16::from_be_bytes([segment[4], segment[5]]) as usize;
    if length < 8 || length > segment.len() {
        return None;
    }
    let segment = &segment[..length];
    let stored = u16::from_be_bytes([segment[6], segment[7]]);
    // Zero checksum is legal only for IPv4 (RFC 768); IPv6
    // requires a real checksum (RFC 8200 §8.1).
    if stored == 0 {
        if ip.src.is_ipv6() {
            return None;
        }
    } else if transport_checksum(ip.src, ip.dst, PROTO_UDP, segment) != 0 {
        return None;
    }
    Some(UdpView {
        src: ip.src,
        dst: ip.dst,
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        payload: segment[8..].to_vec(),
    })
}

struct IcmpView {
    src: IpAddr,
    dst: IpAddr,
    kind: u8,
    code: u8,
    /// Message bytes after type/code/checksum (id+seq for echo,
    /// 4 unused bytes + quoted original for unreachable).
    rest: Vec<u8>,
}

fn parse_icmp(packet: &[u8]) -> Option<IcmpView> {
    let ip = parse_ip_packet(packet)?;
    let expected = match ip.src {
        IpAddr::V4(_) => PROTO_ICMPV4,
        IpAddr::V6(_) => PROTO_ICMPV6,
    };
    let message = &ip.payload;
    if ip.protocol != expected || message.len() < 4 {
        return None;
    }
    let valid = match ip.src {
        IpAddr::V4(_) => checksum(message) == 0,
        IpAddr::V6(_) => transport_checksum(ip.src, ip.dst, PROTO_ICMPV6, message) == 0,
    };
    if !valid {
        return None;
    }
    Some(IcmpView {
        src: ip.src,
        dst: ip.dst,
        kind: message[0],
        code: message[1],
        rest: message[4..].to_vec(),
    })
}

#[test]
fn packet_helpers_validate_lengths_offsets_and_checksums() {
    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();
    let server: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();

    // Variable-length headers: IP options (4 NOPs) + TCP options
    // (MSS) must not shift the payload.
    let packet = tcp_segment_with_options(
        client,
        12345,
        server,
        80,
        1000,
        0,
        0x18,
        b"data",
        &[2, 4, 0x05, 0xb4],
        &[1, 1, 1, 1],
    );
    let view = parse_tcp(&packet).expect("options packet parses");
    assert_eq!(view.payload, b"data");
    assert_eq!((view.src_port, view.dst_port), (12345, 80));

    // Truncation at any layer parses to None, never panics.
    for cut in [0, 1, 10, 19, 20, 30, packet.len() - 1] {
        assert!(parse_tcp(&packet[..cut]).is_none(), "cut={cut}");
        assert!(parse_ip_packet(&packet[..cut]).is_none(), "cut={cut}");
    }

    // Bogus IHL / total length / data offset / checksums.
    let mut bad = packet.clone();
    bad[0] = 0x44; // IHL below the 20-byte minimum
    assert!(parse_ip_packet(&bad).is_none());
    let mut bad = packet.clone();
    bad[2..4].copy_from_slice(&((packet.len() + 4) as u16).to_be_bytes());
    assert!(
        parse_ip_packet(&bad).is_none(),
        "total length beyond packet"
    );
    let mut bad = packet.clone();
    bad[8] ^= 0xff; // TTL flip breaks the header checksum
    assert!(parse_ip_packet(&bad).is_none(), "header checksum");
    let mut bad = tcp_segment_ip(client, 1, server, 2, 0, 0, 0x02, &[]);
    let offset_at = 20 + 12;
    bad[offset_at] = 0x40; // data offset 16 < 20
    assert!(parse_tcp(&bad).is_none(), "data offset below minimum");
    let mut bad = tcp_segment_ip(client, 1, server, 2, 0, 0, 0x02, &[]);
    bad[offset_at] = 0xf0; // data offset beyond the segment
    assert!(parse_tcp(&bad).is_none(), "data offset beyond segment");
    let mut bad = tcp_segment_ip(client, 1, server, 2, 0, 0, 0x02, &[]);
    bad[20 + 16] ^= 0xff; // TCP checksum
    assert!(parse_tcp(&bad).is_none(), "tcp checksum");

    // UDP length field and checksum, IPv4 zero-checksum allowance,
    // IPv6 zero-checksum rejection.
    let udp = udp_packet(client, 53000, server, 53, b"query");
    assert_eq!(parse_udp(&udp).unwrap().payload, b"query");
    let mut bad = udp.clone();
    bad[20 + 4..20 + 6].copy_from_slice(&4u16.to_be_bytes());
    assert!(parse_udp(&bad).is_none(), "udp length below header");
    let mut bad = udp.clone();
    bad[20 + 4..20 + 6].copy_from_slice(&1024u16.to_be_bytes());
    assert!(parse_udp(&bad).is_none(), "udp length beyond packet");
    let mut bad = udp.clone();
    bad[20 + 6] ^= 0xff;
    assert!(parse_udp(&bad).is_none(), "udp checksum");
    let v6_client: IpAddr = "fd00::3".parse().unwrap();
    let v6_server: IpAddr = Ipv6Addr::LOCALHOST.into();
    let udp6 = udp_packet(v6_client, 53000, v6_server, 53, b"query");
    assert_eq!(parse_udp(&udp6).unwrap().payload, b"query");
    let mut bad = udp6.clone();
    bad[40 + 6..40 + 8].copy_from_slice(&[0, 0]);
    assert!(parse_udp(&bad).is_none(), "ipv6 udp zero checksum");
    assert!(
        parse_udp(&udp6[..udp6.len() - 1]).is_none(),
        "ipv6 truncated"
    );

    // ICMP echo round-trips through the parser for both families.
    let echo = icmp_echo_packet(client, server, 0x1234, 7, b"ping");
    let view = parse_icmp(&echo).unwrap();
    assert_eq!((view.kind, view.code), (8, 0));
    assert_eq!(&view.rest[..4], &[0x12, 0x34, 0, 7]);
    let echo6 = icmp_echo_packet(v6_client, v6_server, 0x1234, 7, b"ping");
    assert_eq!(parse_icmp(&echo6).unwrap().kind, 128);
}

// ----------------------------------------------------------------
// Echo servers and channel helpers
// ----------------------------------------------------------------

async fn echo_server_on(bind: &str) -> SocketAddr {
    let listener = TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn echo_server() -> SocketAddr {
    echo_server_on("127.0.0.1:0").await
}

async fn udp_echo_server_on(bind: &str) -> SocketAddr {
    let socket = UdpSocket::bind(bind).await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn recv_packet(host: &mut PacketChannel) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(30), host.rx.recv())
        .await
        .expect("packet timeout")
        .expect("channel closed")
}

/// Nothing may come back: used for drop-method rejects and for
/// malformed packets that must be discarded.
async fn expect_silence(host: &mut PacketChannel) {
    assert!(
        tokio::time::timeout(Duration::from_millis(400), host.rx.recv())
            .await
            .is_err(),
        "expected silence, got a packet back"
    );
}

async fn recv_tcp(channel: &mut PacketChannel) -> TcpView {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let packet = channel.rx.recv().await.expect("channel closed");
            if let Some(view) = parse_tcp(&packet) {
                return view;
            }
        }
    })
    .await
    .expect("timed out waiting for TCP packet")
}

async fn recv_udp(channel: &mut PacketChannel) -> UdpView {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let packet = channel.rx.recv().await.expect("channel closed");
            if let Some(view) = parse_udp(&packet) {
                return view;
            }
        }
    })
    .await
    .expect("timed out waiting for UDP packet")
}

/// Poll a stats condition with a deadline instead of sleeping a
/// fixed duration and hoping the stack caught up.
async fn wait_for_stats(
    handle: &TunHandle,
    what: &str,
    condition: impl Fn(TunStats) -> bool,
) -> TunStats {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let stats = handle.stats();
        if condition(stats) {
            return stats;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}; last stats: {stats:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// One full TCP echo flow through the stack: SYN, data, FIN.
/// Shared by the IPv4 and IPv6 cases so both prove the same
/// handshake/echo/teardown semantics.
async fn run_tcp_echo_flow(
    host: &mut PacketChannel,
    client: IpAddr,
    client_port: u16,
    server: IpAddr,
    server_port: u16,
    payload: &[u8],
) {
    let isn = 1000u32;
    host.tx
        .send(tcp_segment_ip(
            client,
            client_port,
            server,
            server_port,
            isn,
            0,
            0x02,
            &[],
        ))
        .await
        .unwrap();
    let synack = recv_tcp(host).await;
    assert_eq!(synack.src, server);
    assert_eq!(synack.dst, client);
    assert_eq!(synack.src_port, server_port);
    assert_eq!(synack.dst_port, client_port);
    assert_eq!(synack.flags & 0x12, 0x12, "expected SYN+ACK");
    assert_eq!(synack.ack, isn + 1);
    let server_isn = synack.seq;

    host.tx
        .send(tcp_segment_ip(
            client,
            client_port,
            server,
            server_port,
            isn + 1,
            server_isn + 1,
            0x18,
            payload,
        ))
        .await
        .unwrap();
    let mut echoed = Vec::new();
    let mut server_seq_end = server_isn + 1;
    while echoed.len() < payload.len() {
        let view = recv_tcp(host).await;
        if !view.payload.is_empty() {
            server_seq_end = view.seq + view.payload.len() as u32;
            echoed.extend_from_slice(&view.payload);
            // A SYN without MSS can split a full-MTU echo into
            // multiple segments. ACK intermediate data so Nagle
            // can release the short tail before our final FIN.
            if echoed.len() < payload.len() {
                host.tx
                    .send(tcp_segment_ip(
                        client,
                        client_port,
                        server,
                        server_port,
                        isn + 1 + payload.len() as u32,
                        server_seq_end,
                        0x10,
                        &[],
                    ))
                    .await
                    .unwrap();
            }
        }
    }
    assert_eq!(echoed, payload);

    host.tx
        .send(tcp_segment_ip(
            client,
            client_port,
            server,
            server_port,
            isn + 1 + payload.len() as u32,
            server_seq_end,
            0x11,
            &[],
        ))
        .await
        .unwrap();
    let mut saw_fin = false;
    for _ in 0..10 {
        let view = recv_tcp(host).await;
        if view.flags & 0x01 != 0 {
            saw_fin = true;
            host.tx
                .send(tcp_segment_ip(
                    client,
                    client_port,
                    server,
                    server_port,
                    isn + 2 + payload.len() as u32,
                    view.seq + 1,
                    0x10,
                    &[],
                ))
                .await
                .unwrap();
            break;
        }
    }
    assert!(saw_fin, "expected FIN from stack after client FIN");
}

// ----------------------------------------------------------------
// Flows
// ----------------------------------------------------------------

#[tokio::test]
async fn tun_tcp_flow_via_memory_channel_to_direct_echo() {
    let echo = echo_server().await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24"], "mtu": 1500, "stack": "go"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();

    run_tcp_echo_flow(
        &mut host,
        Ipv4Addr::new(172, 19, 0, 3).into(),
        12345,
        Ipv4Addr::new(127, 0, 0, 1).into(),
        echo.port(),
        b"hello tun",
    )
    .await;

    let stats = handle.stats();
    assert_eq!(stats.tcp_flows, 1);
    assert!(stats.packets_in >= 3 && stats.packets_out >= 3);
    handle.shutdown().await;
}

/// Logical default-stack coverage: full MTU payloads must arrive
/// at the direct echo server without either IP or TCP headers.
#[tokio::test]
async fn tun_owned_upload_default_stack_full_mtu_echo() {
    let v4 = echo_server().await;
    let v6 = echo_server_on("[::1]:0").await;
    let json = r#"{
      "inbounds": [{"type": "tun", "tag": "tun-in", "mtu": 1500,
        "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"]}],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    for (client, echo, size) in [("172.19.0.3", v4, 1460), ("fdfe:dcba:9876::3", v6, 1440)] {
        let data: Vec<_> = (0..size).map(|i| i as u8).collect();
        run_tcp_echo_flow(
            &mut host,
            client.parse().unwrap(),
            12345,
            echo.ip(),
            echo.port(),
            &data,
        )
        .await;
    }
    assert_eq!(handle.stats().tcp_flows, 2);
    handle.shutdown().await;
}

/// LAN private destination through TUN -> direct (device
/// report 2026-12-22: iperf3 to a same-subnet Mac fails in
/// direct mode while bare and FlClash work). The destination
/// is this host's own non-loopback private address, so the
/// direct dial leaves through a real interface address
/// instead of loopback; loopback-only coverage cannot prove
/// the private-destination chain.
#[tokio::test]
async fn tun_tcp_flow_to_private_lan_destination_via_direct() {
    // Primary interface address via a connected UDP socket
    // (no traffic sent). CI runners and dev hosts sit on a
    // private LAN; without one there is nothing to prove.
    let probe = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    if probe.connect("8.8.8.8:80").await.is_err() {
        return;
    }
    let host_ip = probe.local_addr().unwrap().ip();
    let IpAddr::V4(host_v4) = host_ip else {
        return;
    };
    if !host_v4.is_private() {
        return;
    }
    let echo = echo_server_on("0.0.0.0:0").await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24"], "mtu": 1500, "stack": "go"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();

    run_tcp_echo_flow(
        &mut host,
        Ipv4Addr::new(172, 19, 0, 3).into(),
        12346,
        host_ip,
        echo.port(),
        b"hello lan",
    )
    .await;

    let stats = handle.stats();
    assert_eq!(stats.tcp_flows, 1);
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_multi_queue_engines_and_memory_pressure() {
    // Batch 4: three device queues (one engine each, flow
    // hashing), ingress batching, and the host memory-
    // pressure source (oom-killer state: 1 = Warning).
    let echo = echo_server().await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24"], "mtu": 1500, "stack": "go"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (host0, mut kernel) = PacketChannel::pair();
    let mut hosts = vec![host0];
    for _ in 0..2 {
        let (host_q, kernel_q) = PacketChannel::pair();
        hosts.push(host_q);
        kernel.extra_queues.push(PacketQueue {
            tx: kernel_q.tx,
            rx: kernel_q.rx,
        });
    }
    let pressure = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(1));
    kernel.memory_pressure = Some(pressure.clone());
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();

    // SYN enters on queue 2; replies may leave on any queue
    // (the flow's hashed queue), data re-enters on queue 0:
    // hashing, not the arrival queue, owns the flow.
    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();
    let server: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let isn = 7000u32;
    hosts[2]
        .tx
        .send(tcp_segment_ip(
            client,
            23456,
            server,
            echo.port(),
            isn,
            0,
            0x02,
            &[],
        ))
        .await
        .unwrap();
    async fn recv_any_tcp(hosts: &mut [PacketChannel]) -> TcpView {
        // State wait, not a sleep poll: poll every queue's
        // receiver so the task wakes on the first packet.
        tokio::time::timeout(
            Duration::from_secs(30),
            std::future::poll_fn(|cx| {
                for host in hosts.iter_mut() {
                    while let std::task::Poll::Ready(Some(packet)) = host.rx.poll_recv(cx) {
                        if let Some(view) = parse_tcp(&packet) {
                            return std::task::Poll::Ready(view);
                        }
                    }
                }
                std::task::Poll::Pending
            }),
        )
        .await
        .expect("timed out waiting for TCP packet on any queue")
    }
    let synack = recv_any_tcp(&mut hosts).await;
    assert_eq!(synack.flags & 0x12, 0x12, "expected SYN+ACK");
    assert_eq!(synack.ack, isn + 1);
    let payload = b"multi queue batch";
    hosts[0]
        .tx
        .send(tcp_segment_ip(
            client,
            23456,
            server,
            echo.port(),
            isn + 1,
            synack.seq + 1,
            0x18,
            payload,
        ))
        .await
        .unwrap();
    let mut echoed = Vec::new();
    while echoed.len() < payload.len() {
        let view = recv_any_tcp(&mut hosts).await;
        echoed.extend_from_slice(&view.payload);
    }
    assert_eq!(echoed, payload);

    let stats = wait_for_stats(&handle, "memory pressure warning applied", |s| {
        s.memory_pressure == 1
    })
    .await;
    assert_eq!(stats.queue_count, 3);
    assert_eq!(stats.tcp_flows, 1);
    assert!(stats.ingress_batches >= 1 && stats.ingress_batch_packets >= 2);
    // Pressure clears back to none.
    pressure.store(0, std::sync::atomic::Ordering::Relaxed);
    wait_for_stats(&handle, "memory pressure cleared", |s| {
        s.memory_pressure == 0
    })
    .await;
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_ipv6_tcp_and_udp_via_memory_channel_to_direct_echo() {
    // IPv6 through the same userspace stack: TCP handshake/echo/
    // FIN and a NATed UDP roundtrip, both to a ::1 echo server
    // via the direct outbound.
    let tcp_echo = echo_server_on("[::1]:0").await;
    let udp_echo = udp_echo_server_on("[::1]:0").await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
        "mtu": 1500, "stack": "go"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();

    let client: IpAddr = "fdfe:dcba:9876::3".parse().unwrap();
    let server: IpAddr = Ipv6Addr::LOCALHOST.into();
    run_tcp_echo_flow(
        &mut host,
        client,
        12346,
        server,
        tcp_echo.port(),
        b"hello tun v6",
    )
    .await;

    host.tx
        .send(udp_packet(
            client,
            53002,
            server,
            udp_echo.port(),
            b"udp v6",
        ))
        .await
        .unwrap();
    let reply = recv_udp(&mut host).await;
    assert_eq!(reply.src, server);
    assert_eq!(reply.dst, client);
    assert_eq!(reply.src_port, udp_echo.port());
    assert_eq!(reply.dst_port, 53002);
    assert_eq!(reply.payload, b"udp v6");

    let stats = wait_for_stats(&handle, "ipv6 udp forwarded", |s| {
        s.udp_forwarded + s.udp_rejected >= 1
    })
    .await;
    assert_eq!(stats.tcp_flows, 1);
    assert_eq!(stats.udp_forwarded, 1);
    assert_eq!(stats.udp_dropped, 0);
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_malformed_packets_dropped_and_valid_still_passes() {
    // Negative cases: every packet below is malformed in exactly
    // one way (truncation, bad length fields, bad checksums,
    // fragmentation, unknown IP version). None may produce a
    // reply or a flow, and a valid packet right after must still
    // pass — zero false drops, stack not wedged.
    let udp_echo = udp_echo_server_on("127.0.0.1:0").await;
    let udp_echo6 = udp_echo_server_on("[::1]:0").await;
    let tcp_echo = echo_server().await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
        "mtu": 1500, "stack": "go"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();

    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();
    let server: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let client6: IpAddr = "fdfe:dcba:9876::3".parse().unwrap();
    let server6: IpAddr = Ipv6Addr::LOCALHOST.into();
    let good_udp = udp_packet(client, 53100, server, udp_echo.port(), b"still alive");

    let mut malformed: Vec<Vec<u8>> = Vec::new();
    // Truncated IPv4 header / truncated payload (total length
    // now beyond the packet).
    malformed.push(good_udp[..10].to_vec());
    malformed.push(good_udp[..good_udp.len() - 3].to_vec());
    // IPv4 header checksum error.
    let mut bad = good_udp.clone();
    bad[8] ^= 0xff;
    malformed.push(bad);
    // UDP checksum error (nonzero but wrong).
    let mut bad = good_udp.clone();
    bad[20 + 6] ^= 0xff;
    malformed.push(bad);
    // UDP length field beyond the packet / below the header.
    let mut bad = good_udp.clone();
    bad[20 + 4..20 + 6].copy_from_slice(&1024u16.to_be_bytes());
    malformed.push(bad);
    let mut bad = good_udp.clone();
    bad[20 + 4..20 + 6].copy_from_slice(&4u16.to_be_bytes());
    malformed.push(bad);
    // Fragmented (MF set): dropped and counted, never reassembled.
    let mut fragment = good_udp.clone();
    fragment[6] |= 0x20;
    fragment[10..12].copy_from_slice(&[0, 0]);
    let sum = checksum(&fragment[..20]);
    fragment[10..12].copy_from_slice(&sum.to_be_bytes());
    malformed.push(fragment);
    // TCP SYN with a bad checksum: no SYN-ACK, no flow.
    let mut bad = tcp_segment_ip(client, 42001, server, tcp_echo.port(), 1000, 0, 0x02, &[]);
    bad[20 + 16] ^= 0xff;
    malformed.push(bad);
    // TCP SYN with a data offset beyond the segment (checksum
    // recomputed so only the offset is wrong).
    let mut bad = tcp_segment_ip(client, 42002, server, tcp_echo.port(), 1000, 0, 0x02, &[]);
    bad[20 + 12] = 0xf0;
    bad[20 + 16..20 + 18].copy_from_slice(&[0, 0]);
    let sum = transport_checksum(client, server, PROTO_TCP, &bad[20..]);
    bad[20 + 16..20 + 18].copy_from_slice(&sum.to_be_bytes());
    malformed.push(bad);
    // ICMP echo with a bad checksum to the tun address.
    let mut bad = icmp_echo_packet(client, Ipv4Addr::new(172, 19, 0, 1).into(), 1, 1, b"ping");
    bad[20 + 2] ^= 0xff;
    malformed.push(bad);
    // Unknown IP version.
    let mut bad = good_udp.clone();
    bad[0] = 0x55;
    malformed.push(bad);
    // IPv6: truncated payload, zero UDP checksum, bad checksum.
    let good_udp6 = udp_packet(client6, 53101, server6, udp_echo6.port(), b"v6");
    malformed.push(good_udp6[..good_udp6.len() - 1].to_vec());
    let mut bad = good_udp6.clone();
    bad[40 + 6..40 + 8].copy_from_slice(&[0, 0]);
    malformed.push(bad);
    let mut bad = good_udp6;
    bad[40 + 6] ^= 0xff;
    malformed.push(bad);

    for packet in &malformed {
        host.tx.send(packet.clone()).await.unwrap();
    }
    expect_silence(&mut host).await;

    // The valid packet right after still passes (UDP echo), and
    // a valid TCP SYN still gets its SYN-ACK: no false drops.
    host.tx.send(good_udp).await.unwrap();
    let reply = recv_udp(&mut host).await;
    assert_eq!(reply.src, server);
    assert_eq!(reply.dst, client);
    assert_eq!(reply.payload, b"still alive");
    // Drain: no late reply to any malformed packet may follow.
    expect_silence(&mut host).await;

    host.tx
        .send(tcp_segment_ip(
            client,
            42003,
            server,
            tcp_echo.port(),
            1000,
            0,
            0x02,
            &[],
        ))
        .await
        .unwrap();
    let synack = recv_tcp(&mut host).await;
    assert_eq!(
        synack.flags & 0x12,
        0x12,
        "expected SYN+ACK after malformed batch"
    );

    let stats = wait_for_stats(&handle, "valid udp forwarded", |s| s.udp_forwarded >= 1).await;
    assert_eq!(stats.fragments_dropped, 1);
    assert!(stats.malformed_dropped >= 12, "{stats:?}");
    assert_eq!(stats.tcp_flows, 1, "malformed SYNs must not create flows");
    assert!(stats.udp_dropped >= 1, "malformed UDP counted: {stats:?}");
    assert_eq!(stats.udp_forwarded, 1);
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_udp_dns_hijack_and_udp_nat_and_icmp_echo() {
    let json = r#"{
      "dns": {
        "servers": [{"type": "hosts", "tag": "hosts",
                     "predefined": {"host.test": ["127.0.0.1"]}}],
        "final": "hosts"
      },
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24"], "dns_mode": "hijack"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();
    // Hijack address = next after tun address (sing-tun Inet4DNSAddress).
    let dns_addr: IpAddr = Ipv4Addr::new(172, 19, 0, 2).into();

    // DNS query over UDP to the hijack address.
    let query = singbox::dns::Message::query(7, "host.test", 1).encode();
    host.tx
        .send(udp_packet(client, 53000, dns_addr, 53, &query))
        .await
        .unwrap();
    let reply = parse_udp(&recv_packet(&mut host).await).expect("valid UDP DNS reply");
    assert_eq!(reply.src, dns_addr);
    assert_eq!(reply.dst, client);
    let resp = singbox::dns::Message::decode(&reply.payload).unwrap();
    assert_eq!(resp.answers[0].ip(), Some("127.0.0.1".parse().unwrap()));

    // Non-DNS UDP: NATed through the UDP session table to direct
    // (send may fail where UDP egress is unavailable; either way
    // it is forwarded/rejected, never silently dropped).
    host.tx
        .send(udp_packet(
            client,
            53001,
            Ipv4Addr::new(8, 8, 8, 8).into(),
            123,
            b"ntp!",
        ))
        .await
        .unwrap();

    // ICMP echo request to the tun address: stack replies locally.
    host.tx
        .send(icmp_echo_packet(
            client,
            Ipv4Addr::new(172, 19, 0, 1).into(),
            1,
            1,
            b"ping",
        ))
        .await
        .unwrap();
    let reply = parse_icmp(&recv_packet(&mut host).await).expect("valid ICMP reply");
    assert_eq!(reply.kind, 0, "expected echo reply type 0");

    // Wait for the NATed UDP packet to be counted (condition
    // wait with deadline, not a fixed sleep).
    let stats = wait_for_stats(&handle, "udp NAT packet counted", |s| {
        s.udp_forwarded + s.udp_rejected >= 1
    })
    .await;
    assert_eq!(stats.udp_dns_hijacked, 1);
    assert_eq!(stats.udp_dropped, 0);
    assert_eq!(stats.udp_forwarded + stats.udp_rejected, 1);
    assert_eq!(stats.icmp_echo_requests, 1);
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_platform_fields_error_listed_at_start() {
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"],
        "auto_route": true, "strict_route": true, "stack": "gvisor",
        "include_package": ["com.example"], "udp_mapping": "address_dependent"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}]
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (_host, kernel) = PacketChannel::pair();
    let err = engine.start_tun("tun-in", kernel).await.err().unwrap();
    let text = err.to_string();
    for needle in ["auto_route", "strict_route", "include_package"] {
        assert!(text.contains(needle), "missing {needle} in: {text}");
    }
    // udp_mapping is implemented (NAT session table), not an error.
    assert!(!text.contains("udp_mapping"), "{text}");
    // stack=gvisor is implemented (batch 5), not an error.
    assert!(!text.contains("stack=gvisor"), "{text}");
    // Host-owned fields are named as such without a platform.
    assert!(text.contains("host-owned"), "{text}");
    // start_inbounds refuses tun without a host open_tun callback.
    let err = engine.start_inbounds().await.err().unwrap();
    assert!(err.to_string().contains("open_tun"), "{err}");
}

#[test]
fn tun_config_validation_collects_problems() {
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["not-a-prefix"],
        "dns_mode": "bogus", "stack": "bogus", "auto_redirect": true,
        "inet4_address": ["172.19.0.1/24"], "gso": true,
        "include_uid_range": ["nocolon"],
        "include_mac_address": ["zz:zz"],
        "udp_timeout": "bogus", "unknown_field": 1
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}]
    }"#;
    let err = option::parse(json).err().unwrap().to_string();
    for needle in [
        "invalid address prefix",
        "unknown dns_mode",
        "unknown stack: bogus",
        "`auto_route` is required by `auto_redirect`",
        "legacy tun address fields are deprecated",
        "GSO option in tun is deprecated",
        "parse include_uid_range",
        "parse include_mac_address",
        "invalid udp_timeout",
        "unknown/unimplemented field: unknown_field",
    ] {
        assert!(err.contains(needle), "missing {needle} in: {err}");
    }

    // Full-field config parses (official option/tun.go + SBR extension).
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "interface_name": "tun0",
        "mtu": 9000, "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "dns_mode": "hijack", "dns_address": ["172.19.0.2"],
        "auto_route": true, "iproute2_table_index": 2022,
        "iproute2_rule_index": 9000, "auto_redirect": true,
        "auto_redirect_disable_mark_mode": true,
        "auto_redirect_input_mark": "0x2023", "auto_redirect_output_mark": 8234,
        "auto_redirect_nfqueue": 100,
        "auto_redirect_iproute2_fallback_rule_index": 32768,
        "exclude_mptcp": true, "loopback_address": ["10.0.0.1"],
        "strict_route": true, "route_address": ["0.0.0.0/1"],
        "route_address_set": ["geoip-cn"],
        "route_exclude_address": ["192.168.0.0/16"],
        "include_interface": ["wlan0"], "exclude_interface": ["rmnet0"],
        "include_uid": [1000], "include_uid_range": ["1000:2000"],
        "exclude_uid": 0, "exclude_uid_range": ["0:999"],
        "include_android_user": [0, 10], "include_package": ["com.a"],
        "exclude_package": ["com.b"],
        "include_mac_address": ["aa:bb:cc:dd:ee:ff"],
        "udp_timeout": 300, "udp_mapping": "endpoint_independent",
        "udp_filtering": "address_and_port_dependent", "udp_nat_max": 4096,
        "multi_queue": false,
        "platform": {"http_proxy": {"enabled": true, "server": "127.0.0.1",
                     "server_port": 8080, "bypass_domain": ["localhost"],
                     "match_domain": ["example.com"]}},
        "stack": "mixed"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}]
    }"#;
    let options = option::parse(json).unwrap();
    let engine = Engine::new(options);
    let tun = engine.tun_options("tun-in").unwrap();
    assert_eq!(tun.mtu, 9000);
    assert_eq!(tun.auto_redirect_input_mark, 0x2023);
    assert_eq!(tun.udp_timeout.as_deref(), Some("300s"));
    assert_eq!(tun.address.len(), 2);
}

#[tokio::test]
async fn tun_reject_methods_tcp_udp_icmp() {
    // route reject methods (option/rule_action.go): default
    // replies (TCP RST, ICMP port/host unreachable), drop
    // discards silently, reply answers ICMP echo.
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24"], "mtu": 1500, "stack": "go"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {
        "rules": [
          {"network": "icmp", "ip_cidr": "192.0.2.1/32",
           "action": "reject", "method": "reply"},
          {"network": "icmp", "ip_cidr": "192.0.2.2/32",
           "action": "reject", "method": "drop"},
          {"network": "icmp", "ip_cidr": "192.0.2.3/32",
           "action": "reject"},
          {"ip_cidr": "203.0.113.0/24",
           "action": "reject", "method": "drop"},
          {"ip_cidr": "198.51.100.0/24", "action": "reject"}
        ],
        "final": "direct"
      }
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client = Ipv4Addr::new(172, 19, 0, 3);

    // TCP default: SYN answered with RST.
    host.tx
        .send(tcp_segment(
            client,
            41001,
            Ipv4Addr::new(198, 51, 100, 1),
            443,
            1000,
            0,
            0x02,
            &[],
        ))
        .await
        .unwrap();
    let reply = parse_tcp(&recv_packet(&mut host).await).expect("valid TCP RST packet");
    assert_ne!(reply.flags & 0x04, 0, "expected RST flag");

    // TCP drop: silence.
    host.tx
        .send(tcp_segment(
            client,
            41002,
            Ipv4Addr::new(203, 0, 113, 1),
            443,
            1000,
            0,
            0x02,
            &[],
        ))
        .await
        .unwrap();
    expect_silence(&mut host).await;

    let udp_to = |dst: Ipv4Addr| udp_packet(client.into(), 41003, dst.into(), 12345, b"data");
    // UDP default: ICMP port-unreachable quoting the original.
    host.tx
        .send(udp_to(Ipv4Addr::new(198, 51, 100, 1)))
        .await
        .unwrap();
    let reply = parse_icmp(&recv_packet(&mut host).await).expect("valid ICMP reply");
    assert_eq!((reply.kind, reply.code), (3, 3), "port unreachable");
    assert_eq!(reply.src, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
    assert_eq!(reply.dst, IpAddr::V4(client));
    // Quoted original header follows the 4 unused bytes.
    // The quote is header + 8 bytes, so its total-length field
    // exceeds the quoted slice by design; check the dst field
    // of the quoted IPv4 header directly.
    let quoted_dst = reply.rest.get(4 + 16..4 + 20).expect("quoted dst field");
    assert_eq!(quoted_dst, Ipv4Addr::new(198, 51, 100, 1).octets());

    // UDP drop: silence.
    host.tx
        .send(udp_to(Ipv4Addr::new(203, 0, 113, 1)))
        .await
        .unwrap();
    expect_silence(&mut host).await;

    let echo_to = |dst: Ipv4Addr| icmp_echo_packet(client.into(), dst.into(), 0x1234, 7, b"ping");
    // ICMP default: host-unreachable.
    host.tx
        .send(echo_to(Ipv4Addr::new(192, 0, 2, 3)))
        .await
        .unwrap();
    let reply = parse_icmp(&recv_packet(&mut host).await).expect("valid ICMP reply");
    assert_eq!((reply.kind, reply.code), (3, 1), "host unreachable");

    // ICMP reply: echo reply with id/sequence preserved.
    host.tx
        .send(echo_to(Ipv4Addr::new(192, 0, 2, 1)))
        .await
        .unwrap();
    let reply = parse_icmp(&recv_packet(&mut host).await).expect("valid ICMP reply");
    assert_eq!(reply.kind, 0, "echo reply");
    assert_eq!(&reply.rest[..4], &[0x12, 0x34, 0, 7]);

    // ICMP drop: silence.
    host.tx
        .send(echo_to(Ipv4Addr::new(192, 0, 2, 2)))
        .await
        .unwrap();
    expect_silence(&mut host).await;

    let stats = handle.stats();
    assert_eq!(stats.tcp_rejected, 2);
    assert_eq!(stats.udp_rejected, 2);
    assert_eq!(stats.icmp_echo_requests, 3);
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_malformed_ext_headers_ports_and_icmp_shapes() {
    // Second malformed batch (stage-4 hardening): IPv6 extension
    // headers must not hide the upper layer from NAT/fragment
    // checks, port 0 and short/mismatched ICMP echo must be
    // dropped, and inbound ICMP replies/errors must not elicit
    // answers. Valid packets interleaved prove no false drops.
    let udp_echo = udp_echo_server_on("127.0.0.1:0").await;
    let udp_echo6 = udp_echo_server_on("[::1]:0").await;
    let tcp_echo = echo_server().await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
        "mtu": 1500, "stack": "go"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();
    let server: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let client6: IpAddr = "fdfe:dcba:9876::3".parse().unwrap();
    let server6: IpAddr = Ipv6Addr::LOCALHOST.into();
    let (client6_ip, server6_ip) = match (client6, server6) {
        (IpAddr::V6(a), IpAddr::V6(b)) => (a, b),
        _ => unreachable!(),
    };

    // Valid UDP behind a Destination Options header: NATed and
    // answered (previously misclassified as protocol 60).
    let segment = udp_packet(client6, 53200, server6, udp_echo6.port(), b"ext-ok")[40..].to_vec();
    let mut payload = vec![PROTO_UDP, 0, 0, 0, 0, 0, 0, 0];
    payload.extend_from_slice(&segment);
    host.tx
        .send(ipv6_packet(client6_ip, server6_ip, 60, &payload))
        .await
        .unwrap();
    let reply = recv_udp(&mut host).await;
    assert_eq!(reply.payload, b"ext-ok");

    let mut malformed: Vec<Vec<u8>> = Vec::new();
    // Fragment header behind Hop-by-Hop (M set): dropped+counted.
    let mut payload = vec![44, 0, 0, 0, 0, 0, 0, 0];
    payload.extend_from_slice(&[PROTO_UDP, 0, 0, 1, 0, 0, 0, 7]);
    payload.extend_from_slice(&segment);
    malformed.push(ipv6_packet(client6_ip, server6_ip, 0, &payload));
    // Truncated extension header (claims 16 bytes, packet ends).
    malformed.push(ipv6_packet(
        client6_ip,
        server6_ip,
        60,
        &[PROTO_UDP, 1, 0, 0],
    ));
    // Port 0 UDP (src and dst) and TCP SYN to port 0.
    malformed.push(udp_packet(client, 0, server, udp_echo.port(), b"zero"));
    malformed.push(udp_packet(client, 53201, server, 0, b"zero"));
    malformed.push(tcp_segment_ip(client, 42010, server, 0, 1000, 0, 0x02, &[]));
    let _ = tcp_echo;
    // Short ICMP echo (4 bytes, no id/sequence), v4 and v6.
    let mut msg = vec![8, 0, 0, 0];
    let sum = checksum(&msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    malformed.push(ip_packet(
        client,
        Ipv4Addr::new(172, 19, 0, 1).into(),
        PROTO_ICMPV4,
        &msg,
    ));
    let mut msg = vec![128, 0, 0, 0];
    let tun6: IpAddr = "fdfe:dcba:9876::1".parse().unwrap();
    let sum = transport_checksum(client6, tun6, PROTO_ICMPV6, &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    malformed.push(ip_packet(client6, tun6, PROTO_ICMPV6, &msg));
    // ICMPv6 echo with bad checksum; ICMPv4 carrying type 128.
    let mut bad = icmp_echo_packet(client6, tun6, 1, 1, b"ping");
    bad[40 + 2] ^= 0xff;
    malformed.push(bad);
    let mut msg = vec![128, 0, 0, 0, 0, 1, 0, 1];
    msg.extend_from_slice(b"ping");
    let sum = checksum(&msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    malformed.push(ip_packet(
        client,
        Ipv4Addr::new(172, 19, 0, 1).into(),
        PROTO_ICMPV4,
        &msg,
    ));
    // Inbound echo reply and destination-unreachable: no answer.
    let mut msg = vec![0, 0, 0, 0, 0, 1, 0, 1];
    msg.extend_from_slice(b"ping");
    let sum = checksum(&msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    malformed.push(ip_packet(
        client,
        Ipv4Addr::new(172, 19, 0, 1).into(),
        PROTO_ICMPV4,
        &msg,
    ));
    let mut msg = vec![3, 3, 0, 0, 0, 0, 0, 0];
    msg.extend_from_slice(&[0x45; 28]);
    let sum = checksum(&msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    malformed.push(ip_packet(
        client,
        Ipv4Addr::new(172, 19, 0, 1).into(),
        PROTO_ICMPV4,
        &msg,
    ));
    // IPv6 TCP SYN bad checksum.
    let mut bad = tcp_segment_ip(client6, 42011, server6, tcp_echo.port(), 1000, 0, 0x02, &[]);
    bad[40 + 16] ^= 0xff;
    malformed.push(bad);

    for packet in &malformed {
        host.tx.send(packet.clone()).await.unwrap();
    }
    expect_silence(&mut host).await;

    // IPv4 UDP zero checksum is legal (RFC 768) and trailing
    // padding beyond IP total length is trimmed: both pass.
    let mut zero = udp_packet(client, 53202, server, udp_echo.port(), b"zero-csum");
    zero[20 + 6..20 + 8].copy_from_slice(&[0, 0]);
    host.tx.send(zero).await.unwrap();
    assert_eq!(recv_udp(&mut host).await.payload, b"zero-csum");
    let mut padded = udp_packet(client, 53203, server, udp_echo.port(), b"padded");
    padded.extend_from_slice(&[0u8; 18]);
    host.tx.send(padded).await.unwrap();
    assert_eq!(recv_udp(&mut host).await.payload, b"padded");
    expect_silence(&mut host).await;

    let stats = wait_for_stats(&handle, "udp forwarded", |s| s.udp_forwarded >= 3).await;
    assert_eq!(stats.fragments_dropped, 1);
    assert_eq!(
        stats.tcp_flows, 0,
        "port-0/bad-checksum SYNs create no flow"
    );
    assert_eq!(stats.icmp_echo_requests, 0);
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_udp_nat_capacity_and_concurrent_burst() {
    // udp_nat_max caps the session table (LRU eviction) and a
    // concurrent burst from many source ports all get replies
    // without exceeding the cap or wedging session creation.
    let udp_echo = udp_echo_server_on("127.0.0.1:0").await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"],
        "mtu": 1500, "stack": "go", "udp_nat_max": 4
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();
    let server: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();

    // Sequential: 10 distinct source ports, cap is 4. Each
    // reply is awaited before the next packet, so LRU eviction
    // only removes idle sessions and every packet is answered.
    for i in 0..10u16 {
        host.tx
            .send(udp_packet(
                client,
                54000 + i,
                server,
                udp_echo.port(),
                format!("seq-{i}").as_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(
            recv_udp(&mut host).await.payload,
            format!("seq-{i}").as_bytes()
        );
        assert!(engine.udp_session_count() <= 4);
    }
    // Concurrent burst at exactly the cap: 4 fresh source ports
    // at once, all answered, table never exceeds the cap.
    // (Bursting far beyond the cap legitimately loses replies
    // to LRU eviction before they arrive, sing-tun freelru
    // semantics; creation-race coverage is in the engine unit
    // test.)
    for i in 0..4u16 {
        host.tx
            .send(udp_packet(
                client,
                54100 + i,
                server,
                udp_echo.port(),
                format!("burst-{i}").as_bytes(),
            ))
            .await
            .unwrap();
    }
    let mut replies = std::collections::HashSet::new();
    for _ in 0..4 {
        replies.insert(recv_udp(&mut host).await.payload);
    }
    assert_eq!(replies.len(), 4, "every burst packet answered");
    assert!(
        engine.udp_session_count() <= 4,
        "session table exceeds udp_nat_max: {}",
        engine.udp_session_count()
    );
    // An evicted source port still works (session recreated).
    host.tx
        .send(udp_packet(client, 54000, server, udp_echo.port(), b"again"))
        .await
        .unwrap();
    assert_eq!(recv_udp(&mut host).await.payload, b"again");
    assert!(engine.udp_session_count() <= 4);
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_auto_redirect_subfields_inert_without_auto_redirect() {
    // Official protocol/tun/inbound.go consumes marks/nfqueue/
    // fallback index only inside the AutoRedirect branch; alone
    // they must not block startup. With auto_redirect they are
    // still listed as unimplemented.
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"],
        "auto_redirect_input_mark": 4660, "auto_redirect_nfqueue": 100,
        "auto_redirect_iproute2_fallback_rule_index": 32768
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}]
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (_host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    handle.shutdown().await;

    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"],
        "auto_route": true, "auto_redirect": true,
        "auto_redirect_input_mark": 4660, "netns": "ns1",
        "multi_queue": true
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}]
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (_host, kernel) = PacketChannel::pair();
    let err = engine.start_tun("tun-in", kernel).await.err().unwrap();
    let text = err.to_string();
    for needle in [
        "auto_redirect",
        "auto_redirect_input_mark",
        "netns",
        "multi_queue",
    ] {
        assert!(text.contains(needle), "missing {needle} in: {text}");
    }
}

#[tokio::test]
async fn tun_empty_address_and_icmp_forwarding() {
    // address may be empty (official option/tun.go: no default,
    // no requirement outside the system stack); flows still
    // work through the any_ip stack.
    let echo = echo_server().await;
    let json = r#"{
      "inbounds": [{"type": "tun", "tag": "tun-in"}],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    run_tcp_echo_flow(
        &mut host,
        Ipv4Addr::new(172, 19, 0, 3).into(),
        40001,
        echo.ip(),
        echo.port(),
        b"empty address flow",
    )
    .await;

    // ICMP echo to a non-tun destination is forwarded through
    // the direct outbound's ping socket, never answered
    // locally: 127.0.0.1 replies for real where a ping socket
    // is available (ping_group_range or CAP_NET_RAW); where it
    // is not, the request is counted dropped, not faked.
    host.tx
        .send(icmp_echo_packet(
            Ipv4Addr::new(172, 19, 0, 3).into(),
            Ipv4Addr::LOCALHOST.into(),
            0x1234,
            7,
            b"forward-me",
        ))
        .await
        .unwrap();
    let stats = wait_for_stats(&handle, "icmp forwarded or dropped", |s| {
        s.icmp_forwarded + s.icmp_dropped >= 1
    })
    .await;
    if stats.icmp_forwarded == 1 {
        let reply = parse_icmp(&recv_packet(&mut host).await).expect("valid ICMP reply");
        assert_eq!(reply.kind, 0);
        assert_eq!(reply.src, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(reply.dst, IpAddr::V4(Ipv4Addr::new(172, 19, 0, 3)));
    }
    handle.shutdown().await;

    // Non-direct outbound: no fake local reply, counted dropped.
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"]
      }],
      "outbounds": [{"type": "block", "tag": "block"}],
      "route": {"final": "block"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    host.tx
        .send(icmp_echo_packet(
            Ipv4Addr::new(172, 19, 0, 3).into(),
            Ipv4Addr::new(8, 8, 8, 8).into(),
            1,
            1,
            b"ping",
        ))
        .await
        .unwrap();
    expect_silence(&mut host).await;
    let stats = handle.stats();
    assert_eq!(stats.icmp_forwarded, 0);
    assert_eq!(stats.icmp_dropped, 1);
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_fragmented_udp_reassembled_and_syn_burst() {
    let echo = udp_echo_server_on("127.0.0.1:0").await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"]
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();

    // One UDP datagram split into two IPv4 fragments (split
    // inside the UDP header+payload at an 8-byte boundary).
    let whole = udp_packet(
        client,
        53002,
        echo.ip(),
        echo.port(),
        b"fragmented-udp-payload",
    );
    let split = 20 + 16;
    let make_fragment = |offset: usize, more: bool, data: &[u8]| {
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&((20 + data.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&0x4242u16.to_be_bytes());
        let field = ((more as u16) << 13) | ((offset / 8) as u16);
        packet.extend_from_slice(&field.to_be_bytes());
        packet.extend_from_slice(&[64, PROTO_UDP, 0, 0]);
        packet.extend_from_slice(&[172, 19, 0, 3]);
        packet.extend_from_slice(&match echo.ip() {
            IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        });
        let sum = checksum(&packet);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend_from_slice(data);
        packet
    };
    host.tx
        .send(make_fragment(16, false, &whole[split..]))
        .await
        .unwrap();
    host.tx
        .send(make_fragment(0, true, &whole[20..split]))
        .await
        .unwrap();
    wait_for_stats(&handle, "fragment reassembled", |s| {
        s.fragments_reassembled >= 1
    })
    .await;
    // Some sandboxes EPERM UDP egress even on loopback; the
    // reassembled datagram must be forwarded or explicitly
    // rejected, never silently dropped. Where UDP works the
    // echo reply must match.
    let stats = wait_for_stats(&handle, "fragmented udp forwarded/rejected", |s| {
        s.udp_forwarded + s.udp_rejected >= 1
    })
    .await;
    assert_eq!(stats.fragments_dropped, 0, "held fragments are not drops");
    assert_eq!(stats.fragments_reassembled, 1);
    if stats.udp_forwarded >= 1 {
        let reply = parse_udp(&recv_packet(&mut host).await).expect("valid UDP reply");
        assert_eq!(reply.payload, b"fragmented-udp-payload");
    }

    // SYN burst: 256 half-open flows to an unroutable target
    // must not stall the stack; a normal flow still completes
    // (capacity admission/eviction is unit-tested at the cap).
    for i in 0..256u16 {
        host.tx
            .send(tcp_segment_ip(
                client,
                20000 + i,
                Ipv4Addr::new(10, 255, 255, 1).into(),
                9,
                1000 + i as u32,
                0,
                0x02,
                &[],
            ))
            .await
            .unwrap();
    }
    let stats = wait_for_stats(&handle, "syn burst admitted", |s| s.tcp_flows >= 256).await;
    assert_eq!(stats.tcp_dropped_capacity, 0);
    let tcp_echo = echo_server().await;
    // A real flow still completes after the burst. Burst
    // SYN-ACK retransmits interleave, so drive this flow
    // manually and ignore packets for other ports.
    host.tx
        .send(tcp_segment_ip(
            client,
            40002,
            tcp_echo.ip(),
            tcp_echo.port(),
            1000,
            0,
            0x02,
            &[],
        ))
        .await
        .unwrap();
    let synack = loop {
        let view = recv_tcp(&mut host).await;
        if view.dst_port == 40002 && view.flags & 0x12 == 0x12 {
            break view;
        }
    };
    host.tx
        .send(tcp_segment_ip(
            client,
            40002,
            tcp_echo.ip(),
            tcp_echo.port(),
            1001,
            synack.seq + 1,
            0x18,
            b"after burst",
        ))
        .await
        .unwrap();
    let mut echoed = Vec::new();
    while echoed.len() < 11 {
        let view = recv_tcp(&mut host).await;
        if view.dst_port == 40002 {
            echoed.extend_from_slice(&view.payload);
        }
    }
    assert_eq!(echoed, b"after burst");
    handle.shutdown().await;
}

#[tokio::test]
async fn tun_pre_match_bypass_without_outbound_accepts_and_continues() {
    // Official pre-match: bypass without outbound returns a
    // bypass verdict at that rule; the plain TUN dispatcher
    // falls back to accept and L4 matching skips the bypass
    // rule, so the final direct outbound still carries the
    // flow (true kernel bypass needs auto_redirect nfqueue).
    let tcp_echo = echo_server().await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24"], "mtu": 1500, "stack": "go"
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {
        "rules": [{"ip_cidr": ["127.0.0.0/8"], "action": "bypass"}],
        "final": "direct"
      }
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();
    let server: IpAddr = Ipv4Addr::LOCALHOST.into();
    run_tcp_echo_flow(
        &mut host,
        client,
        23456,
        server,
        tcp_echo.port(),
        b"bypass accept",
    )
    .await;
    let stats = handle.stats();
    assert!(
        stats.dispatcher_bypass_accepted >= 1,
        "bypass verdict accepted by dispatcher: {stats:?}"
    );
    assert!(stats.dispatcher_judged >= 1, "{stats:?}");
    handle.shutdown().await;
}

// ----------------------------------------------------------------
// Stack options (batch 5): system / mixed / gvisor
// ----------------------------------------------------------------

#[tokio::test]
async fn tun_gvisor_stack_echo_and_local_icmp_reply() {
    // stack=gvisor: own engine with gVisor local-stack buffer
    // sizes; TCP/UDP echo like the go stack, accepted ICMP
    // echo answered locally (gVisor ICMP forwarder), and
    // loopback_address hairpin before judging.
    let echo = echo_server().await;
    let udp_echo = udp_echo_server_on("127.0.0.1:0").await;
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24"], "mtu": 1500, "stack": "gvisor",
        "loopback_address": ["10.0.0.1"]
      }],
      "outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 1}
      ],
      "route": {
        "rules": [{"network": "icmp", "outbound": "proxy"}],
        "final": "direct"
      }
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();

    run_tcp_echo_flow(
        &mut host,
        client,
        12345,
        Ipv4Addr::new(127, 0, 0, 1).into(),
        echo.port(),
        b"hello gvisor",
    )
    .await;

    host.tx
        .send(udp_packet(
            client,
            53000,
            Ipv4Addr::new(127, 0, 0, 1).into(),
            udp_echo.port(),
            b"udp gvisor",
        ))
        .await
        .unwrap();
    // Some sandboxes EPERM UDP egress even on loopback (see
    // fragmented-UDP test): forwarded must echo, rejected
    // must be explicit, never silent.
    let stats = wait_for_stats(&handle, "gvisor udp forwarded/rejected", |s| {
        s.udp_forwarded + s.udp_rejected >= 1
    })
    .await;
    if stats.udp_forwarded >= 1 {
        let reply = recv_udp(&mut host).await;
        assert_eq!(reply.payload, b"udp gvisor");
    }

    // Accepted ICMP echo (proxy leaf cannot carry ICMP):
    // local synthesized reply, source = destination.
    host.tx
        .send(icmp_echo_packet(
            client,
            Ipv4Addr::new(192, 0, 2, 1).into(),
            7,
            1,
            b"ping",
        ))
        .await
        .unwrap();
    let reply = parse_icmp(&recv_packet(&mut host).await).expect("icmp reply");
    assert_eq!(reply.kind, 0);
    assert_eq!(reply.src, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(reply.dst, client);

    // loopback_address hairpin: addresses swapped, ports kept.
    host.tx
        .send(tcp_segment_ip(
            client,
            23456,
            Ipv4Addr::new(10, 0, 0, 1).into(),
            8080,
            1000,
            0,
            0x02,
            &[],
        ))
        .await
        .unwrap();
    let hairpin = recv_tcp(&mut host).await;
    assert_eq!(hairpin.src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(hairpin.dst, client);
    assert_eq!(hairpin.src_port, 23456);
    assert_eq!(hairpin.dst_port, 8080);
    handle.shutdown().await;
}

// macOS only assigns 127.0.0.1 by default. Both listener fixtures
// use NAT source port 10000 there, so serialize the real socket legs.
#[cfg(target_os = "macos")]
static NAT_SOCKET: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn tun_system_stack_nat_listener_and_mixed_udp() {
    #[cfg(target_os = "macos")]
    let _guard = NAT_SOCKET.lock().await;
    // stack=system/mixed: accepted TCP is NAT-rewritten to
    // next:nat -> interface:listener and written back for
    // kernel termination. The test plays the kernel: it
    // connects to the listener from next:nat-port, which the
    // accept loop maps back to the original tuple and dials.
    // Distinct interface/next per stack: rebinding the same
    // NAT tuple in the second iteration races TIME_WAIT.
    for (stack, iface, next) in [
        ("system", "127.0.0.1", "127.0.0.2"),
        #[cfg(not(target_os = "macos"))]
        ("mixed", "127.0.0.3", "127.0.0.4"),
        #[cfg(target_os = "macos")]
        ("mixed", "127.0.0.1", "127.0.0.2"),
    ] {
        let echo = echo_server().await;
        let udp_echo = udp_echo_server_on("127.0.0.1:0").await;
        let json = format!(
            r#"{{
          "inbounds": [{{
            "type": "tun", "tag": "tun-in",
            "address": ["{iface}/24"], "mtu": 1500, "stack": "{stack}"
          }}],
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 1}}
          ],
          "route": {{
            "rules": [
              {{"network": "icmp", "outbound": "proxy"}},
              {{"ip_cidr": "192.0.2.9/32", "action": "reject"}}
            ],
            "final": "direct"
          }}
        }}"#
        );
        let engine = Engine::new(option::parse(&json).unwrap());
        let (mut host, kernel) = PacketChannel::pair();
        let handle = engine.start_tun("tun-in", kernel).await.unwrap();
        let client: IpAddr = Ipv4Addr::new(172, 19, 0, 3).into();
        let server: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();

        // SYN judged accept -> rewritten writeback (golden:
        // src next 127.0.0.2, NAT port 10000, dst interface).
        host.tx
            .send(tcp_segment_ip(
                client,
                12345,
                server,
                echo.port(),
                1000,
                0,
                0x02,
                &[],
            ))
            .await
            .unwrap();
        let rewritten = recv_tcp(&mut host).await;
        assert_eq!(rewritten.src, next.parse::<IpAddr>().unwrap(), "{stack}");
        assert_eq!(rewritten.src_port, 10000, "{stack} NAT port from 10000");
        assert_eq!(rewritten.dst, iface.parse::<IpAddr>().unwrap(), "{stack}");
        let listener_port = rewritten.dst_port;
        assert_ne!(listener_port, echo.port());
        assert_eq!(rewritten.flags & 0x02, 0x02);

        // Kernel side: connect from next:nat to the listener;
        // accept maps to client->echo and relays.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        // Keep the exact next-IP checks on the synthetic packets.
        // As in check_tcp_dns_hijack, the accept lookup uses the
        // rewritten source port, even on a single-address loopback.
        #[cfg(target_os = "macos")]
        socket.set_reuseaddr(true).unwrap();
        let bind_ip = if cfg!(target_os = "macos") {
            Ipv4Addr::LOCALHOST
        } else {
            next.parse::<Ipv4Addr>().unwrap()
        };
        socket.bind(SocketAddr::from((bind_ip, 10000))).unwrap();
        let mut stream = socket
            .connect(SocketAddr::from((
                iface.parse::<Ipv4Addr>().unwrap(),
                listener_port,
            )))
            .await
            .unwrap();
        assert_eq!(
            stream.local_addr().unwrap(),
            SocketAddr::from((bind_ip, rewritten.src_port))
        );
        assert_eq!(
            stream.peer_addr().unwrap(),
            SocketAddr::new(rewritten.dst, listener_port)
        );
        stream.write_all(b"hello system").await.unwrap();
        let mut buf = [0u8; 12];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello system", "{stack}");
        drop(stream);

        // Return packet from the listener is rewritten back
        // to destination -> source.
        host.tx
            .send(tcp_segment_ip(
                iface.parse::<IpAddr>().unwrap(),
                listener_port,
                next.parse::<IpAddr>().unwrap(),
                10000,
                5000,
                1001,
                0x12,
                &[],
            ))
            .await
            .unwrap();
        let back = recv_tcp(&mut host).await;
        assert_eq!(back.src, server, "{stack}");
        assert_eq!(back.src_port, echo.port(), "{stack}");
        assert_eq!(back.dst, client, "{stack}");
        assert_eq!(back.dst_port, 12345, "{stack}");

        // UDP: system UDPNat / mixed gVisor-forwarder NAT,
        // both dispatcher sessions here.
        host.tx
            .send(udp_packet(
                client,
                53000,
                server,
                udp_echo.port(),
                b"udp nat",
            ))
            .await
            .unwrap();
        let stats = wait_for_stats(&handle, "udp forwarded/rejected", |s| {
            s.udp_forwarded + s.udp_rejected >= 1
        })
        .await;
        if stats.udp_forwarded >= 1 {
            let reply = recv_udp(&mut host).await;
            assert_eq!(reply.payload, b"udp nat", "{stack}");
        }

        // Accepted ICMP echo answered locally.
        host.tx
            .send(icmp_echo_packet(
                client,
                Ipv4Addr::new(192, 0, 2, 1).into(),
                7,
                1,
                b"ping",
            ))
            .await
            .unwrap();
        let reply = parse_icmp(&recv_packet(&mut host).await).expect("icmp reply");
        assert_eq!(reply.kind, 0, "{stack}");
        assert_eq!(reply.src, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));

        // Rejected SYN: RST from the stack, never NATed.
        host.tx
            .send(tcp_segment_ip(
                client,
                12346,
                Ipv4Addr::new(192, 0, 2, 9).into(),
                80,
                2000,
                0,
                0x02,
                &[],
            ))
            .await
            .unwrap();
        let rst = recv_tcp(&mut host).await;
        assert_eq!(rst.flags & 0x04, 0x04, "{stack} RST");
        assert_eq!(rst.src, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
        assert_eq!(rst.dst_port, 12346);
        assert_eq!(rst.ack, 2001);

        let stats = handle.stats();
        assert_eq!(stats.system_nat_sessions, 1, "{stack}: {stats:?}");
        assert_eq!(stats.tcp_flows, 1, "{stack}");
        handle.shutdown().await;
    }
}

#[tokio::test]
async fn tun_system_stack_validation_errors() {
    // NewSystem: missing interface address / no next address.
    for (address, needle) in [
        ("[]", "missing interface address"),
        (
            r#"["172.19.0.1/32"]"#,
            "need one more IPv4 address in first prefix for system stack",
        ),
        (
            r#"["fd00::1/128"]"#,
            "need one more IPv6 address in first prefix for system stack",
        ),
    ] {
        let json = format!(
            r#"{{
          "inbounds": [{{
            "type": "tun", "tag": "tun-in",
            "address": {address}, "mtu": 1500, "stack": "system"
          }}],
          "outbounds": [{{"type": "direct", "tag": "direct"}}]
        }}"#
        );
        let engine = Engine::new(option::parse(&json).unwrap());
        let (_host, kernel) = PacketChannel::pair();
        let err = engine.start_tun("tun-in", kernel).await.err().unwrap();
        assert!(err.to_string().contains(needle), "{err}");
    }
    // protocol/tun/inbound.go: multi_queue requires ""/"go".
    let json = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/24"],
        "stack": "mixed", "multi_queue": true
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}]
    }"#;
    let err = option::parse(json).err().unwrap().to_string();
    assert!(
        err.contains("`multi_queue` requires sing-tun's own TCP/IP stack"),
        "{err}"
    );
}

#[tokio::test]
async fn tun_hijacked_dns_owner_uses_original_udp_socket() {
    use std::sync::{Arc, Mutex};
    let json = r#"{
      "dns": {
        "servers": [{"type":"hosts","tag":"hosts","predefined":{"host.test":["192.0.2.12"]}}],
        "rules": [{"domain":"host.test","package_name":"org.example.test","server":"hosts"},
                  {"action":"reject"}],
        "final":"hosts"
      },
      "inbounds":[{"type":"tun","tag":"tun-in","stack":"go","mtu":1500,
                   "address":["172.18.0.1/30"],"dns_mode":"hijack"}],
      "outbounds":[{"type":"direct","tag":"direct"}],
      "route":{"find_process":true,"final":"direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    engine.set_platform_host(true);
    let client: IpAddr = "172.18.0.1".parse().unwrap();
    let resolver: IpAddr = "172.18.0.2".parse().unwrap();
    engine.set_host_environment(common::HostEnvironment {
        interface_addresses: vec![client],
        ..Default::default()
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    engine.set_owner_finder(Some(Arc::new(move |proto, src, sp, dst, dp| {
        seen.lock()
            .unwrap()
            .push((proto, src.to_owned(), sp, dst.to_owned(), dp));
        (proto == 17 && src == "172.18.0.1" && sp == 53000 && dst == "172.18.0.2" && dp == 53).then(
            || adapter::ConnectionOwner {
                user_id: 10001,
                package_names: vec!["org.example.test".into()],
                ..Default::default()
            },
        )
    })));
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let query = singbox::dns::Message::query(7, "host.test", 1).encode();
    host.tx
        .send(udp_packet(client, 53000, resolver, 53, &query))
        .await
        .unwrap();
    let reply = parse_udp(&recv_packet(&mut host).await).expect("valid reply");
    let resp = singbox::dns::Message::decode(&reply.payload).unwrap();
    handle.shutdown().await;
    assert_eq!((reply.src, reply.dst, resp.id), (resolver, client, 7));
    let calls = calls.lock().unwrap();
    println!("owner={calls:?} answers={}", resp.answers.len());
    assert!(
        !calls.is_empty()
            && calls
                .iter()
                .all(|c| c == &(17, client.to_string(), 53000, resolver.to_string(), 53))
    );
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(resp.answers[0].ip(), Some("192.0.2.12".parse().unwrap()));
}

#[tokio::test]
async fn tun_tcp_dns_rule_on_non_synthetic_destination() {
    check_tcp_dns_hijack("go").await;
}

#[tokio::test]
async fn tun_system_and_mixed_tcp_dns_via_loopback_listener() {
    #[cfg(target_os = "macos")]
    let _guard = NAT_SOCKET.lock().await;
    for stack in ["system", "mixed"] {
        check_tcp_dns_hijack(stack).await;
    }
}

async fn check_tcp_dns_hijack(stack: &str) {
    // A real DNS-over-TCP exchange, including the two-byte length prefix.
    // Block by default: a fallback dial cannot reach any resolver.
    let json = r#"{
      "dns": {"servers": [{"type": "hosts", "tag": "hosts",
              "predefined": {"tcp.test": ["192.0.2.12"]}}], "final": "hosts"},
      "inbounds": [{"type":"tun", "tag":"tun-in", "stack":"go",
                     "address":["172.19.0.1/24"], "dns_mode":"hijack"}],
      "outbounds": [{"type":"block", "tag":"blocked"}],
      "route": {"rules": [{"network":"tcp", "port":53, "action":"hijack-dns"}],
                "final":"blocked"}
    }"#;
    let json = json
        .replace(r#""stack":"go""#, &format!(r#""stack":"{stack}""#))
        .replace("172.19.0.1/24", "127.0.0.1/24");
    let engine = Engine::new(option::parse(&json).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();
    let client = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 3));
    let server = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
    let send = |seq, ack, flags, data: &[u8]| {
        tcp_segment_ip(client, 43001, server, 53, seq, ack, flags, data)
    };
    host.tx.send(send(1000, 0, 0x02, &[])).await.unwrap();
    let syn_ack = recv_tcp(&mut host).await;
    let query = singbox::dns::Message::query(37, "tcp.test", 1).encode();
    let mut request = (query.len() as u16).to_be_bytes().to_vec();
    request.extend_from_slice(&query);
    let mut frame = Vec::new();
    if stack == "go" {
        assert_eq!(syn_ack.flags & 0x12, 0x12);
        assert_eq!(syn_ack.ack, 1001);
        let mut ack = syn_ack.seq.wrapping_add(1);
        host.tx.send(send(1001, ack, 0x18, &request)).await.unwrap();
        for _ in 0..10 {
            let part = recv_tcp(&mut host).await;
            assert_eq!(
                (part.src, part.src_port, part.dst, part.dst_port),
                (server, 53, client, 43001)
            );
            assert_eq!(part.flags & 0x04, 0);
            if part.payload.is_empty() {
                continue;
            }
            assert_eq!(part.seq, ack);
            ack = ack.wrapping_add(part.payload.len() as u32);
            frame.extend_from_slice(&part.payload);
            host.tx
                .send(send(1001 + request.len() as u32, ack, 0x10, &[]))
                .await
                .unwrap();
            if frame.len() >= 2
                && frame.len() >= 2 + u16::from_be_bytes([frame[0], frame[1]]) as usize
            {
                break;
            }
        }
    } else {
        // Exercise the original NAT rewrite. macOS lacks a 127.0.0.2
        // alias, so emulate the kernel leg from localhost using the
        // rewritten source port (the listener's actual lookup key).
        assert_eq!(syn_ack.src, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
        assert_eq!(syn_ack.dst, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(syn_ack.flags & 0x12, 0x02);
        assert_eq!(syn_ack.src_port, 10000);
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket
            .bind(SocketAddr::new(
                Ipv4Addr::LOCALHOST.into(),
                syn_ack.src_port,
            ))
            .unwrap();
        let mut stream = socket
            .connect(SocketAddr::new(syn_ack.dst, syn_ack.dst_port))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            stream.write_all(&request).await.unwrap();
            let len = stream.read_u16().await.unwrap();
            frame.extend_from_slice(&len.to_be_bytes());
            frame.resize(2 + len as usize, 0);
            stream.read_exact(&mut frame[2..]).await.unwrap();
        })
        .await
        .expect("framed DNS over the NAT listener");
    }
    assert!(frame.len() >= 14);
    assert_eq!(
        usize::from(u16::from_be_bytes([frame[0], frame[1]])),
        frame.len() - 2
    );
    assert_eq!(&frame[2..4], &37u16.to_be_bytes());
    assert_ne!(frame[4] & 0x80, 0);
    let answer = singbox::dns::Message::decode(&frame[2..]).unwrap();
    assert_eq!(answer.answers[0].ip(), Some("192.0.2.12".parse().unwrap()));
    assert_eq!(handle.stats().udp_dns_hijacked, 0);
    handle.shutdown().await;
}
