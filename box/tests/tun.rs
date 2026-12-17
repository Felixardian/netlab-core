use singbox::tun::PacketChannel;
use singbox::Engine;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut packet = Vec::with_capacity(total);
    packet.extend_from_slice(&[0x45, 0]);
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0x40, 0, 64, protocol, 0, 0]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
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
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.extend_from_slice(&[0x50, flags]);
    segment.extend_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]);
    segment.extend_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&segment);
    let sum = checksum(&pseudo);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    ipv4_packet(src, dst, 6, &segment)
}

struct TcpView {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn parse_tcp(packet: &[u8]) -> Option<TcpView> {
    if packet.len() < 40 || packet[9] != 6 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    let segment = &packet[ihl..];
    let data_offset = (segment[12] >> 4) as usize * 4;
    Some(TcpView {
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
        flags: segment[13],
        payload: segment[data_offset..].to_vec(),
    })
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

    let client = Ipv4Addr::new(172, 19, 0, 3);
    let server = Ipv4Addr::new(127, 0, 0, 1);
    let client_port = 12345u16;
    let server_port = echo.port();
    let isn = 1000u32;

    // SYN -> SYN-ACK from the userspace stack.
    host.tx
        .send(tcp_segment(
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
    let synack = recv_tcp(&mut host).await;
    assert_eq!(synack.src, server);
    assert_eq!(synack.dst, client);
    assert_eq!(synack.src_port, server_port);
    assert_eq!(synack.dst_port, client_port);
    assert_eq!(synack.flags & 0x12, 0x12, "expected SYN+ACK");
    assert_eq!(synack.ack, isn + 1);
    let server_isn = synack.seq;

    // ACK + data -> echoed data segment.
    host.tx
        .send(tcp_segment(
            client,
            client_port,
            server,
            server_port,
            isn + 1,
            server_isn + 1,
            0x18,
            b"hello tun",
        ))
        .await
        .unwrap();
    let mut echoed = Vec::new();
    let mut server_seq_end = server_isn + 1;
    while echoed.len() < 9 {
        let view = recv_tcp(&mut host).await;
        if !view.payload.is_empty() {
            server_seq_end = view.seq + view.payload.len() as u32;
            echoed.extend_from_slice(&view.payload);
        }
    }
    assert_eq!(echoed, b"hello tun");

    // ACK echoed data, then FIN; expect FIN from stack.
    host.tx
        .send(tcp_segment(
            client,
            client_port,
            server,
            server_port,
            isn + 1 + 9,
            server_seq_end,
            0x11,
            &[],
        ))
        .await
        .unwrap();
    let mut saw_fin = false;
    for _ in 0..10 {
        let view = recv_tcp(&mut host).await;
        if view.flags & 0x01 != 0 {
            saw_fin = true;
            // Final ACK.
            host.tx
                .send(tcp_segment(
                    client,
                    client_port,
                    server,
                    server_port,
                    isn + 2 + 9,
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
    let stats = handle.stats();
    assert_eq!(stats.tcp_flows, 1);
    assert!(stats.packets_in >= 3 && stats.packets_out >= 3);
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
    let client = Ipv4Addr::new(172, 19, 0, 3);
    // Hijack address = next after tun address (sing-tun Inet4DNSAddress).
    let dns_addr = Ipv4Addr::new(172, 19, 0, 2);

    // DNS query over UDP to the hijack address.
    let query = singbox::dns::Message::query(7, "host.test", 1).encode();
    let mut udp = Vec::new();
    udp.extend_from_slice(&53000u16.to_be_bytes());
    udp.extend_from_slice(&53u16.to_be_bytes());
    udp.extend_from_slice(&((8 + query.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(&query);
    host.tx
        .send(ipv4_packet(client, dns_addr, 17, &udp))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(30), host.rx.recv())
        .await
        .expect("dns reply timeout")
        .expect("channel closed");
    assert_eq!(reply[9], 17, "expected UDP reply");
    assert_eq!(&reply[12..16], &dns_addr.octets());
    assert_eq!(&reply[16..20], &client.octets());
    let resp = singbox::dns::Message::decode(&reply[28..]).unwrap();
    assert_eq!(resp.answers[0].ip(), Some("127.0.0.1".parse().unwrap()));

    // Non-DNS UDP: NATed through the UDP session table to direct
    // (send may fail where UDP egress is unavailable; either way
    // it is forwarded/rejected, never silently dropped).
    let mut udp2 = Vec::new();
    udp2.extend_from_slice(&53001u16.to_be_bytes());
    udp2.extend_from_slice(&123u16.to_be_bytes());
    udp2.extend_from_slice(&12u16.to_be_bytes());
    udp2.extend_from_slice(&[0, 0]);
    udp2.extend_from_slice(b"ntp!");
    host.tx
        .send(ipv4_packet(client, Ipv4Addr::new(8, 8, 8, 8), 17, &udp2))
        .await
        .unwrap();

    // ICMP echo request to the tun address: stack replies locally.
    let mut icmp = vec![8u8, 0, 0, 0, 0, 1, 0, 1];
    icmp.extend_from_slice(b"ping");
    let sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    host.tx
        .send(ipv4_packet(client, Ipv4Addr::new(172, 19, 0, 1), 1, &icmp))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(30), host.rx.recv())
        .await
        .expect("icmp reply timeout")
        .expect("channel closed");
    assert_eq!(reply[9], 1, "expected ICMP reply");
    assert_eq!(reply[20], 0, "expected echo reply type 0");

    // Give the stack a moment to count the NATed UDP packet.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stats = handle.stats();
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
    for needle in [
        "auto_route",
        "strict_route",
        "stack=gvisor",
        "include_package",
    ] {
        assert!(text.contains(needle), "missing {needle} in: {text}");
    }
    // udp_mapping is implemented (NAT session table), not an error.
    assert!(!text.contains("udp_mapping"), "{text}");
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

    async fn recv_packet(host: &mut PacketChannel) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(30), host.rx.recv())
            .await
            .expect("packet timeout")
            .expect("channel closed")
    }
    async fn expect_silence(host: &mut PacketChannel) {
        assert!(
            tokio::time::timeout(Duration::from_millis(400), host.rx.recv())
                .await
                .is_err(),
            "drop method must discard silently"
        );
    }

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
    let reply = recv_packet(&mut host).await;
    assert_eq!(reply[9], 6, "expected TCP RST packet");
    assert_ne!(reply[20 + 13] & 0x04, 0, "expected RST flag");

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

    let udp_packet = |dst: Ipv4Addr| {
        let mut udp = Vec::new();
        udp.extend_from_slice(&41003u16.to_be_bytes());
        udp.extend_from_slice(&12345u16.to_be_bytes());
        udp.extend_from_slice(&12u16.to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(b"data");
        ipv4_packet(client, dst, 17, &udp)
    };
    // UDP default: ICMP port-unreachable quoting the original.
    host.tx
        .send(udp_packet(Ipv4Addr::new(198, 51, 100, 1)))
        .await
        .unwrap();
    let reply = recv_packet(&mut host).await;
    assert_eq!(reply[9], 1, "expected ICMP reply");
    assert_eq!((reply[20], reply[21]), (3, 3), "port unreachable");
    assert_eq!(&reply[12..16], &Ipv4Addr::new(198, 51, 100, 1).octets());
    assert_eq!(&reply[16..20], &client.octets());
    // Quoted original header starts after ICMP header.
    assert_eq!(
        &reply[28 + 16..28 + 20],
        &Ipv4Addr::new(198, 51, 100, 1).octets()
    );

    // UDP drop: silence.
    host.tx
        .send(udp_packet(Ipv4Addr::new(203, 0, 113, 1)))
        .await
        .unwrap();
    expect_silence(&mut host).await;

    let echo_packet = |dst: Ipv4Addr| {
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0, 7];
        icmp.extend_from_slice(b"ping");
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        ipv4_packet(client, dst, 1, &icmp)
    };
    // ICMP default: host-unreachable.
    host.tx
        .send(echo_packet(Ipv4Addr::new(192, 0, 2, 3)))
        .await
        .unwrap();
    let reply = recv_packet(&mut host).await;
    assert_eq!(reply[9], 1);
    assert_eq!((reply[20], reply[21]), (3, 1), "host unreachable");

    // ICMP reply: echo reply with id/sequence preserved.
    host.tx
        .send(echo_packet(Ipv4Addr::new(192, 0, 2, 1)))
        .await
        .unwrap();
    let reply = recv_packet(&mut host).await;
    assert_eq!(reply[9], 1);
    assert_eq!(reply[20], 0, "echo reply");
    assert_eq!(&reply[24..28], &[0x12, 0x34, 0, 7]);

    // ICMP drop: silence.
    host.tx
        .send(echo_packet(Ipv4Addr::new(192, 0, 2, 2)))
        .await
        .unwrap();
    expect_silence(&mut host).await;

    let stats = handle.stats();
    assert_eq!(stats.tcp_rejected, 2);
    assert_eq!(stats.udp_rejected, 2);
    assert_eq!(stats.icmp_echo_requests, 3);
    handle.shutdown().await;
}
