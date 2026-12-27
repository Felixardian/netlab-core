//! UDP data plane: packet formats (sing-quic hy2/tuic), route
//! network=udp rules, urltest TCP/UDP separate selection, and
//! gated real-UDP chains (SOCKS5 UDP ASSOCIATE and tun UDP NAT
//! through direct to a UDP echo server).
//!
//! Real UDP tests are `#[ignore]`d and require
//! SINGBOX_RUST_UDP_TESTS=1 (CI runs them as a mandatory gated
//! step; missing env var panics instead of skipping), matching
//! tests/dns.rs.

use singbox::quic::{hy2_udp_pack, hy2_udp_unpack, tuic_udp_pack, tuic_udp_unpack};
use singbox::tun::PacketChannel;
use singbox::udp::UdpAddr;
use singbox::{Engine, Target};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn engine(json: &str) -> std::sync::Arc<Engine> {
    Engine::new(option::parse(json).unwrap())
}

fn udp_target(host: &str, port: u16) -> Target {
    Target {
        host: host.into(),
        port,
        network: "udp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    }
}

#[test]
fn hy2_tuic_udp_pack_unpack_round_trip() {
    let dst = UdpAddr::new("8.8.8.8", 53);
    // sing-quic hysteria2/packet.go udpMessage.pack
    let packet = hy2_udp_pack(0x11223344, 7, 0, 1, &dst, b"query");
    let (session, message) = hy2_udp_unpack(&packet).unwrap();
    assert_eq!(session, 0x11223344);
    assert_eq!(message.packet_id, 7);
    assert_eq!(message.fragment_id, 0);
    assert_eq!(message.fragment_total, 1);
    assert_eq!(message.destination, dst);
    assert_eq!(message.data, b"query");

    // FQDN destination.
    let fqdn = UdpAddr::new("dns.example.com", 5353);
    let packet = hy2_udp_pack(9, 1, 0, 2, &fqdn, b"x");
    let (_, message) = hy2_udp_unpack(&packet).unwrap();
    assert_eq!(message.destination, fqdn);
    assert_eq!(message.fragment_total, 2);

    // sing-quic tuic/packet.go udpMessage.pack: [5, 2] prefix,
    // fragment > 0 carries the empty address (0xff).
    let packet = tuic_udp_pack(0x1234, 3, 2, 0, Some(&dst), b"part0");
    assert_eq!(&packet[..2], &[5, 2]);
    let (session, message) = tuic_udp_unpack(&packet).unwrap();
    assert_eq!(session, 0x1234);
    assert_eq!(message.packet_id, 3);
    assert_eq!(message.fragment_total, 2);
    assert_eq!(message.destination, dst);
    assert_eq!(message.data, b"part0");

    let packet = tuic_udp_pack(0x1234, 3, 2, 1, None, b"part1");
    let (_, message) = tuic_udp_unpack(&packet).unwrap();
    assert_eq!(message.fragment_id, 1);
    assert_eq!(message.data, b"part1");

    let packet = tuic_udp_pack(1, 1, 1, 0, Some(&fqdn), b"y");
    let (_, message) = tuic_udp_unpack(&packet).unwrap();
    assert_eq!(message.destination, fqdn);
}

#[tokio::test]
async fn route_network_udp_reject_and_network_restriction() {
    // route network=udp + reject (route/route.go
    // routePacketConnection reject action).
    let engine = engine(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"network":"udp","action":"reject"}],
                     "final":"direct"}}"#,
    );
    let err = engine
        .listen_packet(&udp_target("8.8.8.8", 53))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("rejected"), "{err}");

    // NetworkList restriction: tcp-only socks refuses UDP
    // (direct outbound has no network field upstream).
    let engine = self::engine(
        r#"{"outbounds":[{"type":"socks","tag":"direct","server":"127.0.0.1",
              "server_port":1,"network":["tcp"]}],
            "route":{"final":"direct"}}"#,
    );
    let err = engine
        .listen_packet(&udp_target("8.8.8.8", 53))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("does not support network udp"), "{err}");

    // Unported UDP relays error explicitly, never silently.
    let engine = self::engine(
        r#"{"outbounds":[{"type":"shadowtls","tag":"st","server":"127.0.0.1",
              "server_port":443,"version":3,"password":"p",
              "tls":{"enabled":true,"server_name":"example.com"},
              "detour":"direct"},
             {"type":"direct","tag":"direct"}],
            "route":{"final":"st"}}"#,
    );
    let err = engine
        .listen_packet(&udp_target("8.8.8.8", 53))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("does not support network udp"), "{err}");
}

/// HTTP probe target answering HEAD with 204 (urltest probe).
async fn probe_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

/// SOCKS5 server delaying the CONNECT reply (measurably slower).
async fn slow_socks_server(delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = [0u8; 3];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 4];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let _ = stream.read_exact(&mut ip).await;
                        Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = stream.read_exact(&mut len).await;
                        let mut name = vec![0u8; len[0] as usize];
                        let _ = stream.read_exact(&mut name).await;
                        String::from_utf8_lossy(&name).into_owned()
                    }
                    _ => return,
                };
                let mut port = [0u8; 2];
                let _ = stream.read_exact(&mut port).await;
                tokio::time::sleep(delay).await;
                let Ok(mut upstream) =
                    TcpStream::connect((host.as_str(), u16::from_be_bytes(port))).await
                else {
                    return;
                };
                let _ = stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn urltest_tcp_udp_separate_selection() {
    // protocol/group/urltest.go Select(network): the fast member
    // is tcp-only (NetworkList), so TCP picks it while
    // UDP must pick the slower UDP-capable member.
    let probe = probe_server().await;
    let slow = slow_socks_server(Duration::from_millis(150)).await;
    let fast = slow_socks_server(Duration::ZERO).await;
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["slow","fast"],
              "url":"http://127.0.0.1:{}/","interval":"1h",
              "idle_timeout":"2h","tolerance":1}},
            {{"type":"socks","tag":"slow","server":"127.0.0.1",
              "server_port":{}}},
            {{"type":"socks","tag":"fast","server":"127.0.0.1",
              "server_port":{},"network":["tcp"]}}],
           "route":{{"final":"auto"}}}}"#,
        probe.port(),
        slow.port(),
        fast.port()
    );
    let engine = engine(&json);
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies["slow"] > latencies["fast"], "{latencies:?}");
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("fast"));
    assert_eq!(engine.urltest_selected_udp("auto").as_deref(), Some("slow"));
}

fn require_real_udp() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
}

async fn udp_echo_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            socket.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    addr
}

/// SOCKS5 UDP ASSOCIATE on the mixed inbound -> direct -> UDP echo,
/// two packets over one association (session reuse).
#[tokio::test]
#[ignore]
async fn socks5_udp_associate_real_loopback() {
    require_real_udp();
    let echo = udp_echo_server().await;
    let engine = engine(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1",
              "listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"final":"direct"}}"#,
    );
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();

    let mut control = TcpStream::connect(proxy).await.unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    control.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    // UDP ASSOCIATE, requested address 0.0.0.0:0.
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut head = [0u8; 10];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "associate failed: {head:?}");
    assert_eq!(head[3], 0x01);
    let relay = SocketAddr::from((
        Ipv4Addr::new(head[4], head[5], head[6], head[7]),
        u16::from_be_bytes([head[8], head[9]]),
    ));
    assert_ne!(relay.port(), 0);

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for payload in [b"hello udp".as_slice(), b"second packet".as_slice()] {
        let packet = singbox::udp::socks_udp_encode(
            &UdpAddr::new(echo.ip().to_string(), echo.port()),
            payload,
        );
        client.send_to(&packet, relay).await.unwrap();
        let mut buf = vec![0u8; 65536];
        let (n, _peer) = tokio::time::timeout(Duration::from_secs(30), client.recv_from(&mut buf))
            .await
            .expect("udp reply timed out")
            .unwrap();
        let (source, data) = singbox::udp::socks_udp_decode(&buf[..n]).unwrap();
        assert_eq!(source.port, echo.port());
        assert_eq!(data, payload);
    }
    assert_eq!(engine.udp_session_count(), 1);
    drop(control);
}

/// beta.6 uses the first UDP source as flow metadata, but sends even
/// outstanding replies to the latest sender of this association.
#[tokio::test]
#[ignore]
async fn socks5_udp_associate_rsv_and_latest_sender() {
    require_real_udp();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = UdpAddr::new("127.0.0.1", origin.local_addr().unwrap().port());
    let engine = engine(
        r#"{"inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
    );
    let addrs = engine.start_inbounds().await.unwrap();
    let mut control = TcpStream::connect(*addrs.values().next().unwrap())
        .await
        .unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    control
        .write_all(&[5, 3, 0x7e, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut head = [0; 10];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(&head[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
    let relay = SocketAddr::from((Ipv4Addr::LOCALHOST, u16::from_be_bytes([head[8], head[9]])));
    assert_ne!(relay.port(), 0);

    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_ne!(a.local_addr().unwrap(), b.local_addr().unwrap());
    let mut buf = [0; 256];
    let mut flow = None;
    let wait = Duration::from_secs(5);
    // The origin observes each send before proceeding, so the delayed
    // first reply cannot race the second source update.
    for (sender, payload) in [(&a, b"hold"), (&b, b"next"), (&a, b"back")] {
        let packet = singbox::udp::socks_udp_encode(&dst, payload);
        sender.send_to(&packet, relay).await.unwrap();
        let (n, peer) = tokio::time::timeout(wait, origin.recv_from(&mut buf))
            .await
            .expect("origin receive timed out")
            .unwrap();
        assert_eq!(&buf[..n], payload);
        assert_eq!(*flow.get_or_insert(peer), peer, "outbound flow changed");
        assert_eq!(engine.udp_session_count(), 1);
        if payload == b"hold" {
            continue;
        }
        let reply = if payload == b"next" { b"hold" } else { b"back" };
        origin.send_to(reply, peer).await.unwrap();
        let (n, from) = tokio::time::timeout(wait, sender.recv_from(&mut buf))
            .await
            .expect("latest sender did not receive reply")
            .unwrap();
        assert_eq!(from, relay);
        let (source, data) = singbox::udp::socks_udp_decode(&buf[..n]).unwrap();
        assert_eq!(source, dst);
        assert_eq!(data, reply);
    }
    drop(control);
}

/// tun non-DNS UDP -> NAT session table -> direct -> UDP echo;
/// reply packet synthesized back to the tun client.
#[tokio::test]
#[ignore]
async fn tun_udp_nat_real_loopback() {
    require_real_udp();
    let echo = udp_echo_server().await;
    let engine = engine(
        r#"{"inbounds":[{"type":"tun","tag":"tun-in",
              "address":["172.19.0.1/24"],"mtu":1500,"stack":"go"}],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"final":"direct"}}"#,
    );
    let (mut host, kernel) = PacketChannel::pair();
    let handle = engine.start_tun("tun-in", kernel).await.unwrap();

    let client = Ipv4Addr::new(172, 19, 0, 3);
    let server = Ipv4Addr::new(127, 0, 0, 1);
    let client_port = 40000u16;
    let payload = b"tun udp echo";
    let mut udp = Vec::new();
    udp.extend_from_slice(&client_port.to_be_bytes());
    udp.extend_from_slice(&echo.port().to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    host.tx
        .send(ipv4_packet(client, server, 17, &udp))
        .await
        .unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let packet = host.rx.recv().await.expect("channel closed");
            if packet.len() >= 28 && packet[9] == 17 {
                return packet;
            }
        }
    })
    .await
    .expect("tun udp reply timed out");
    assert_eq!(&reply[12..16], &server.octets());
    assert_eq!(&reply[16..20], &client.octets());
    assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), echo.port());
    assert_eq!(u16::from_be_bytes([reply[22], reply[23]]), client_port);
    assert_eq!(&reply[28..], payload);
    assert_eq!(handle.stats().udp_forwarded, 1);
    assert_eq!(engine.udp_session_count(), 1);
    handle.shutdown().await;
}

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

/// Fake STUN server: binding success with XOR-MAPPED-ADDRESS =
/// the request source (RFC 5389), so loopback realm peers
/// discover their real local address.
async fn fake_stun_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            if n < 20 {
                continue;
            }
            let mut response = Vec::new();
            response.extend_from_slice(&0x0101u16.to_be_bytes());
            response.extend_from_slice(&12u16.to_be_bytes());
            response.extend_from_slice(&buf[4..20]);
            // XOR-MAPPED-ADDRESS attribute.
            response.extend_from_slice(&0x0020u16.to_be_bytes());
            response.extend_from_slice(&8u16.to_be_bytes());
            response.push(0);
            response.push(1); // IPv4
            let xport = peer.port() ^ 0x2112;
            response.extend_from_slice(&xport.to_be_bytes());
            let cookie = 0x2112A442u32.to_be_bytes();
            let ip = match peer.ip() {
                std::net::IpAddr::V4(v4) => v4.octets(),
                _ => [127, 0, 0, 1],
            };
            for i in 0..4 {
                response.push(ip[i] ^ cookie[i]);
            }
            let _ = socket.send_to(&response, peer).await;
        }
    });
    addr
}

/// Hysteria2 realm loopback: hysteria-realm service + fake
/// STUN + hy2 inbound realm registration + hy2 outbound realm
/// connect/punch, then TCP echo through the punched QUIC
/// connection. NAT traversal itself is not exercised (both
/// peers on loopback); control/STUN/punch/QUIC wiring is.
#[tokio::test]
#[ignore]
async fn hysteria2_realm_real_loopback() {
    require_real_udp();
    // TCP echo target.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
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
    let stun = fake_stun_server().await;
    // Realm control service.
    let control = engine(
        r#"{"log":{"disabled":true},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "services":[{"type":"hysteria-realm","tag":"realm",
              "listen":"127.0.0.1","listen_port":0,
              "users":[{"name":"bob","token":"realm-token","max_realms":2}]}]}"#,
    );
    control.start_services().await.unwrap();
    let control_addr = control.service_addr("realm").unwrap();
    let realm_json = format!(
        r#"{{"server_url":"http://{control_addr}","token":"realm-token",
             "realm_id":"myrealm","stun_servers":["{stun}"],
             "ip_version":4}}"#
    );
    // Server: hy2 inbound with realm.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let cert_lines: Vec<&str> = cert_pem.lines().collect();
    let cert_json = serde_json::to_string(&cert_lines).unwrap();
    let key_pem = cert.key_pair.serialize_pem();
    let key_lines: Vec<&str> = key_pem.lines().collect();
    let key_json = serde_json::to_string(&key_lines).unwrap();
    let server = engine(&format!(
        r#"{{"log":{{"disabled":true}},
            "inbounds":[{{"type":"hysteria2","tag":"hy2-in",
              "listen":"127.0.0.1","listen_port":0,
              "users":[{{"name":"u","password":"pw"}}],
              "tls":{{"enabled":true,"server_name":"localhost",
                      "certificate":{cert_json},"key":{key_json}}},
              "realm":{realm_json}}}] ,
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#
    ));
    server.start_inbounds().await.unwrap();
    // Registration is async (STUN + register); give it a moment,
    // retrying the dial until the realm is registered.
    let client = engine(&format!(
        r#"{{"log":{{"disabled":true}},
            "inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1",
              "listen_port":0}}],
            "outbounds":[{{"type":"hysteria2","tag":"proxy",
              "password":"pw",
              "tls":{{"enabled":true,"server_name":"localhost",
                      "insecure":true}},
              "realm":{realm_json}}}] ,
            "route":{{"final":"proxy"}}}}"#
    ));
    let target = Target {
        host: "127.0.0.1".into(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let mut last_err = String::new();
    let mut stream = None;
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_secs(15), client.dial(&target)).await {
            Ok(Ok(connected)) => {
                stream = Some(connected);
                break;
            }
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "dial timeout".into(),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let mut stream = stream.unwrap_or_else(|| panic!("realm dial failed: {last_err}"));
    stream.write_all(b"realm-ping").await.unwrap();
    let mut got = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut got))
        .await
        .expect("realm echo timed out")
        .unwrap();
    assert_eq!(&got, b"realm-ping");
}
