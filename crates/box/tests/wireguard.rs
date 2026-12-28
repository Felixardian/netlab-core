//! WireGuard endpoint tests.
//!
//! Config validation references official `option/wireguard.go`,
//! `protocol/wireguard/endpoint.go` and
//! `transport/wireguard/endpoint.go`. The real-chain test runs a
//! self-implemented WireGuard peer (boringtun responder + own
//! TCP engine inner stack, echo TCP/UDP) and drives it through sing-box JSON:
//! mixed inbound -> selector -> wireguard endpoint -> peer. It
//! needs real UDP, so it is gated like the other UDP tests:
//! `SINGBOX_RUST_UDP_TESTS=1` in CI, panic (not skip) when unset.

use singbox::{Engine, Target};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn keypair(seed: u8) -> ([u8; 32], String, String) {
    let private = [seed; 32];
    let secret = boringtun::x25519::StaticSecret::from(private);
    let public = boringtun::x25519::PublicKey::from(&secret);
    (
        private,
        base64_encode(&private),
        base64_encode(public.as_bytes()),
    )
}

#[test]
fn wireguard_config_validation_collects_problems() {
    let (_, client_priv, _) = keypair(1);
    let (_, _, peer_pub) = keypair(2);
    // Valid full config parses; endpoint shares outbound namespace.
    let json = format!(
        r#"{{
          "endpoints": [{{
            "type": "wireguard", "tag": "wg", "mtu": 1280,
            "address": ["10.0.0.2/24", "fd00::2/64"],
            "private_key": "{client_priv}",
            "peers": [{{
              "address": "example.com", "port": 51820,
              "public_key": "{peer_pub}",
              "allowed_ips": ["0.0.0.0/0", "::/0"],
              "persistent_keepalive_interval": 25,
              "reserved": [1, 2, 3]
            }}],
            "udp_timeout": "5m", "workers": 2
          }}],
          "outbounds": [{{"type": "selector", "tag": "proxy", "outbounds": ["wg"]}}],
          "route": {{"final": "proxy"}}
        }}"#
    );
    let options = option::parse(&json).unwrap();
    assert_eq!(options.endpoints.len(), 1);

    // Problems listed all at once (official error wording).
    let json = r#"{
      "endpoints": [{
        "type": "wireguard", "tag": "wg",
        "address": ["not-a-prefix"], "private_key": "aGVsbG8=",
        "listen_port": 51820, "detour": "direct",
        "peers": [{"address": "127.0.0.1", "port": 51820,
                   "public_key": "!!!", "reserved": [1, 2],
                   "allowed_ips": []}],
        "bogus_field": 1
      }],
      "outbounds": [{"type": "direct", "tag": "wg"}]
    }"#;
    let err = option::parse(json).err().unwrap().to_string();
    for needle in [
        "unknown field: bogus_field",
        "invalid private key, required 32 bytes, got 5",
        "invalid address prefix",
        "`listen_port` is conflict with `detour`",
        "decode public key for peer 0",
        "missing allowed ips for peer 0",
        "invalid reserved value for peer 0, required 3 bytes, got 2",
    ] {
        assert!(err.contains(needle), "missing {needle} in: {err}");
    }

    // Duplicate tag across endpoints/outbounds (shared namespace).
    let json = format!(
        r#"{{
          "endpoints": [{{"type": "wireguard", "tag": "wg",
            "address": ["10.0.0.2/24"], "private_key": "{client_priv}",
            "peers": [{{"address": "127.0.0.1", "port": 51820,
                        "public_key": "{peer_pub}",
                        "allowed_ips": ["0.0.0.0/0"]}}]}}],
          "outbounds": [{{"type": "direct", "tag": "wg"}}]
        }}"#
    );
    let err = option::parse(&json).err().unwrap().to_string();
    assert!(err.contains("duplicate outbound tag: wg"), "{err}");

    // Other endpoint types: typed options, unknown fields listed.
    for ty in [
        "tailscale",
        "masque-client",
        "openvpn-client",
        "openconnect",
        "ikev2-client",
    ] {
        let json = format!(
            r#"{{"endpoints": [{{"type": "{ty}", "tag": "e", "nope": 1}}],
                "outbounds": [{{"type": "direct", "tag": "direct"}}]}}"#
        );
        let err = option::parse(&json).err().unwrap().to_string();
        assert!(err.contains(ty), "{err}");
        assert!(err.contains("unknown field: nope"), "{err}");
    }
}

#[tokio::test]
async fn wireguard_system_invalid_name_errors_at_start() {
    // EP2: system:true bridges a Linux TUN (name/mtu/address/
    // gso); an invalid interface name is a start error before
    // any device is created (valid-name creation needs
    // CAP_NET_ADMIN and is not exercised in CI).
    let (_, client_priv, _) = keypair(3);
    let (_, _, peer_pub) = keypair(4);
    let json = format!(
        r#"{{
          "endpoints": [{{
            "type": "wireguard", "tag": "wg", "system": true, "name": "wg0/bad",
            "on_demand": true, "address": ["10.0.0.2/24"],
            "private_key": "{client_priv}",
            "peers": [{{"address": "127.0.0.1", "port": 51820,
                        "public_key": "{peer_pub}",
                        "allowed_ips": ["0.0.0.0/0"]}}]
          }}],
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"final": "wg"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let err = engine.start_endpoints().await.err().unwrap().to_string();
    assert!(err.contains("system interface"), "{err}");
    assert!(err.contains("wg0/bad"), "{err}");
    assert!(!err.contains("on_demand"), "{err}");
}

#[tokio::test]
async fn wireguard_negative_workers_errors_at_start() {
    // wireguard-go NewDevice panics on negative workers
    // (WaitGroup.Add); here it is an explicit start error.
    // workers: 0 = available parallelism, N = N encryption +
    // N decryption workers (endpoint unit tests cover the
    // concurrent pools).
    let (_, client_priv, _) = keypair(7);
    let (_, _, peer_pub) = keypair(8);
    let json = format!(
        r#"{{
          "endpoints": [{{
            "type": "wireguard", "tag": "wg", "workers": -1,
            "address": ["10.0.0.2/24"],
            "private_key": "{client_priv}",
            "peers": [{{
              "address": "127.0.0.1", "port": 51820,
              "public_key": "{peer_pub}",
              "allowed_ips": ["0.0.0.0/0"]
            }}]
          }}],
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"final": "wg"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let err = engine.start_endpoints().await.err().unwrap().to_string();
    assert!(err.contains("workers must not be negative"), "{err}");
}

#[tokio::test]
async fn wireguard_on_demand_and_gso_start_userspace() {
    // on_demand runs the controller (keep-idle default true);
    // gso is system-device-only upstream, userspace no-op.
    let (_, client_priv, _) = keypair(5);
    let (_, _, peer_pub) = keypair(6);
    let json = format!(
        r#"{{
          "endpoints": [{{
            "type": "wireguard", "tag": "wg", "on_demand": true,
            "gso": true, "address": ["10.0.0.2/24"],
            "private_key": "{client_priv}",
            "peers": [{{"address": "127.0.0.1", "port": 51821,
                        "public_key": "{peer_pub}",
                        "allowed_ips": ["0.0.0.0/0"]}}]
          }}],
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"final": "wg"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_endpoints().await.unwrap();
}

// ---- self-implemented WireGuard peer (responder + inner stack) ----

fn udp_reply_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    // Reuse the core builder through a minimal local copy of the
    // IPv4/UDP framing (checksum zero is accepted by our client
    // NAT path, which does not verify UDP checksums).
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut packet = Vec::with_capacity(total);
    packet.extend_from_slice(&[0x45, 0]);
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(&src_port.to_be_bytes());
    packet.extend_from_slice(&dst_port.to_be_bytes());
    packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    packet
}

async fn spawn_peer(
    server_private: [u8; 32],
    client_public_b64: &str,
    reserved: [u8; 3],
) -> SocketAddr {
    spawn_peer_marked(server_private, client_public_b64, reserved, b"").await
}

/// Like spawn_peer, but UDP echo replies carry `marker`
/// as a payload prefix so multi-peer tests can tell
/// which peer answered.
async fn spawn_peer_marked(
    server_private: [u8; 32],
    client_public_b64: &str,
    reserved: [u8; 3],
    marker: &'static [u8],
) -> SocketAddr {
    use boringtun::noise::{Tunn, TunnResult};
    use netstack::tcp_engine::{TcpEngine, TcpEngineConfig};

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let client_public: [u8; 32] = option::base64_decode_strict(client_public_b64)
        .unwrap()
        .try_into()
        .unwrap();
    tokio::spawn(async move {
        let mut tunn = Tunn::new(
            boringtun::x25519::StaticSecret::from(server_private),
            boringtun::x25519::PublicKey::from(client_public),
            None,
            Some(25),
            1,
            None,
        );
        // Inner TCP echo on the own engine (10.0.0.1:8080 any-IP
        // accept, same engine the TUN/endpoint stacks run).
        let mut engine = TcpEngine::new(TcpEngineConfig {
            mtu: 1408,
            ..Default::default()
        });
        let mut conn = None;
        let mut echo_pending: VecDeque<u8> = VecDeque::new();
        let mut udp_replies: VecDeque<Vec<u8>> = VecDeque::new();
        let started = std::time::Instant::now();
        let mut client_addr: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65536];
        let mut timer = tokio::time::interval(Duration::from_millis(200));
        loop {
            let now_ms = started.elapsed().as_millis() as u64;
            engine.poll(now_ms);
            if let Some(id) = conn {
                if engine.read_ready_len(id) > 0 {
                    echo_pending.extend(engine.read(id, 64 * 1024, now_ms));
                }
                while !echo_pending.is_empty() {
                    let space = engine.write_space(id);
                    if space == 0 {
                        break;
                    }
                    let chunk: Vec<u8> = echo_pending
                        .drain(..echo_pending.len().min(space))
                        .collect();
                    let accepted = engine.write(id, &chunk, now_ms);
                    if accepted < chunk.len() {
                        for b in chunk[accepted..].iter().rev() {
                            echo_pending.push_front(*b);
                        }
                        break;
                    }
                }
                if engine.peer_eof(id) && echo_pending.is_empty() {
                    engine.close_write(id, now_ms);
                }
            }
            let mut inner: Vec<Vec<u8>> = engine.take_output();
            inner.extend(udp_replies.drain(..));
            for packet in inner {
                let mut out = vec![0u8; (packet.len() + 64).max(2048)];
                if let TunnResult::WriteToNetwork(data) = tunn.encapsulate(&packet, &mut out) {
                    let mut data = data.to_vec();
                    if reserved != [0; 3] && data.len() > 3 {
                        data[1..4].copy_from_slice(&reserved);
                    }
                    if let Some(client) = client_addr {
                        let _ = socket.send_to(&data, client).await;
                    }
                }
            }
            tokio::select! {
                recv = socket.recv_from(&mut buf) => {
                    let Ok((n, src)) = recv else { break };
                    client_addr = Some(src);
                    let mut data = buf[..n].to_vec();
                    if reserved != [0; 3] && data.len() > 3 {
                        // client_bind.go semantics on the peer side.
                        assert_eq!(&data[1..4], &reserved, "reserved bytes patched");
                        data[1..4].copy_from_slice(&[0, 0, 0]);
                    }
                    let mut first = true;
                    loop {
                        let mut out = vec![0u8; 65536];
                        let result = if first {
                            first = false;
                            tunn.decapsulate(Some(src.ip()), &data, &mut out)
                        } else {
                            tunn.decapsulate(None, &[], &mut out)
                        };
                        match result {
                            TunnResult::WriteToNetwork(packet) => {
                                let mut packet = packet.to_vec();
                                if reserved != [0; 3] && packet.len() > 3 {
                                    packet[1..4].copy_from_slice(&reserved);
                                }
                                let _ = socket.send_to(&packet, src).await;
                            }
                            TunnResult::WriteToTunnelV4(packet, _) => {
                                let packet = packet.to_vec();
                                let now_ms = started.elapsed().as_millis() as u64;
                                // Inner UDP echo on any port.
                                if packet.len() >= 28 && packet[9] == 17 {
                                    let ihl = (packet[0] & 0x0f) as usize * 4;
                                    let udp = &packet[ihl..];
                                    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
                                    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
                                    let mut payload = marker.to_vec();
                                    payload.extend_from_slice(&udp[8..]);
                                    udp_replies.push_back(udp_reply_packet(
                                        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
                                        dst_port,
                                        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
                                        src_port,
                                        &payload,
                                    ));
                                } else if packet.len() >= 40 && packet[9] == 6 {
                                    let ihl = (packet[0] & 0x0f) as usize * 4;
                                    let flags = packet[ihl + 13];
                                    let is_syn = flags & 0x02 != 0 && flags & 0x10 == 0;
                                    if is_syn && conn.is_none() {
                                        conn = engine.accept_syn(&packet, now_ms);
                                    } else {
                                        engine.input(&packet, now_ms);
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                }
                _ = timer.tick() => {
                    let mut out = vec![0u8; 2048];
                    if let TunnResult::WriteToNetwork(packet) = tunn.update_timers(&mut out) {
                        let mut packet = packet.to_vec();
                        if reserved != [0; 3] && packet.len() > 3 {
                            packet[1..4].copy_from_slice(&reserved);
                        }
                        if let Some(client) = client_addr {
                            let _ = socket.send_to(&packet, client).await;
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    });
    addr
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn wireguard_real_chain_tcp_and_udp_echo() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    let (_, client_priv, client_pub) = keypair(11);
    let (server_priv, _, server_pub) = keypair(22);
    let reserved = [9u8, 8, 7];
    let peer_addr = spawn_peer(server_priv, &client_pub, reserved).await;
    let json = format!(
        r#"{{
          "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                         "listen": "127.0.0.1", "listen_port": 0}}],
          "endpoints": [{{
            "type": "wireguard", "tag": "wg",
            "tcp_congestion_control": "bbr",
            "address": ["10.0.0.2/24"],
            "private_key": "{client_priv}",
            "peers": [{{
              "address": "127.0.0.1", "port": {},
              "public_key": "{server_pub}",
              "allowed_ips": ["0.0.0.0/0"],
              "persistent_keepalive_interval": 25,
              "reserved": [9, 8, 7]
            }}]
          }}],
          "outbounds": [{{"type": "selector", "tag": "proxy", "outbounds": ["wg"]}}],
          "route": {{"final": "proxy"}}
        }}"#,
        peer_addr.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let mixed = addrs["mixed-in"];

    // TCP through mixed SOCKS5 -> selector -> wireguard -> peer echo.
    let mut stream = TcpStream::connect(mixed).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1];
    req.extend_from_slice(&8080u16.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut head))
        .await
        .expect("socks connect timeout")
        .unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    stream.write_all(b"hello wireguard").await.unwrap();
    let mut echoed = vec![0u8; 15];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .unwrap();
    assert_eq!(echoed, b"hello wireguard");

    // UDP through the endpoint packet connection.
    let target = Target {
        host: "10.0.0.1".into(),
        port: 5353,
        network: "udp".into(),
        inbound: "mixed-in".into(),
        meta: Default::default(),
    };
    let conn = engine.listen_packet(&target).await.unwrap();
    conn.send_to(b"udp-ping", &singbox::udp::UdpAddr::new("10.0.0.1", 5353))
        .await
        .unwrap();
    let (src, payload) = tokio::time::timeout(Duration::from_secs(30), conn.recv_from())
        .await
        .expect("udp echo timeout")
        .unwrap();
    assert_eq!(payload, b"udp-ping");
    assert_eq!(src.host, "10.0.0.1");
    assert_eq!(src.port, 5353);
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn wireguard_peer_selection_by_tag() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    // Two peers, no allowed_ips (official 1.15 new mode):
    // p1 is the default route, p2 only reachable through
    // a {"tag": "wg", "peer": "p2"} reference. UDP echo
    // markers prove which peer carried the traffic.
    let (_, client_priv, client_pub) = keypair(31);
    let (priv_a, _, pub_a) = keypair(32);
    let (priv_b, _, pub_b) = keypair(33);
    let addr_a = spawn_peer_marked(priv_a, &client_pub, [0; 3], b"A:").await;
    let addr_b = spawn_peer_marked(priv_b, &client_pub, [0; 3], b"B:").await;
    let config = |final_ref: &str| {
        format!(
            r#"{{
              "log": {{"disabled": true}},
              "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                             "listen": "127.0.0.1", "listen_port": 0}}],
              "endpoints": [{{
                "type": "wireguard", "tag": "wg",
                "address": ["10.0.0.2/24"],
                "private_key": "{client_priv}",
                "peers": [
                  {{"tag": "p1", "address": "127.0.0.1", "port": {},
                    "public_key": "{pub_a}",
                    "persistent_keepalive_interval": 25}},
                  {{"tag": "p2", "address": "127.0.0.1", "port": {},
                    "public_key": "{pub_b}",
                    "persistent_keepalive_interval": 25}}
                ]
              }}],
              "outbounds": [{{"type": "direct", "tag": "direct"}}],
              "route": {{"final": {final_ref}}}
            }}"#,
            addr_a.port(),
            addr_b.port()
        )
    };
    async fn udp_echo(engine: &std::sync::Arc<Engine>) -> Vec<u8> {
        let target = Target {
            host: "10.0.0.1".into(),
            port: 5353,
            network: "udp".into(),
            inbound: "mixed-in".into(),
            meta: Default::default(),
        };
        let conn = engine.listen_packet(&target).await.unwrap();
        // Retry sends until the handshake completes.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            conn.send_to(b"ping", &singbox::udp::UdpAddr::new("10.0.0.1", 5353))
                .await
                .unwrap();
            match tokio::time::timeout(Duration::from_secs(2), conn.recv_from()).await {
                Ok(Ok((_, payload))) => return payload,
                _ => assert!(std::time::Instant::now() < deadline, "udp echo timeout"),
            }
        }
    }

    // Derived reference selects the second peer.
    let engine = Engine::new(option::parse(&config(r#"{"tag": "wg", "peer": "p2"}"#)).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    assert_eq!(udp_echo(&engine).await, b"B:ping");

    // TCP through the derived peer stack as well.
    let mixed = addrs["mixed-in"];
    let mut stream = TcpStream::connect(mixed).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1];
    req.extend_from_slice(&8080u16.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut head))
        .await
        .expect("socks connect timeout")
        .unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    stream.write_all(b"via p2").await.unwrap();
    let mut echoed = vec![0u8; 6];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .unwrap();
    assert_eq!(echoed, b"via p2");
    drop(stream);
    drop(engine);

    // Plain string reference dials the first peer
    // (default route).
    let engine = Engine::new(option::parse(&config(r#""wg""#)).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(udp_echo(&engine).await, b"A:ping");
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn wireguard_mixed_allowed_ips_and_tag() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    // reF1nd mixed mode: p1 carries allowed_ips + tag
    // (primary table + outbound-only peer stack), p2 is
    // tag-only. Plain reference routes via the explicit
    // table to p1; peer references select either peer.
    let (_, client_priv, client_pub) = keypair(41);
    let (priv_a, _, pub_a) = keypair(42);
    let (priv_b, _, pub_b) = keypair(43);
    let addr_a = spawn_peer_marked(priv_a, &client_pub, [0; 3], b"A:").await;
    let addr_b = spawn_peer_marked(priv_b, &client_pub, [0; 3], b"B:").await;
    let config = |final_ref: &str| {
        format!(
            r#"{{
              "log": {{"disabled": true}},
              "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                             "listen": "127.0.0.1", "listen_port": 0}}],
              "endpoints": [{{
                "type": "wireguard", "tag": "wg",
                "address": ["10.0.0.2/24"],
                "private_key": "{client_priv}",
                "peers": [
                  {{"tag": "p1", "address": "127.0.0.1", "port": {},
                    "public_key": "{pub_a}",
                    "allowed_ips": ["10.0.0.0/24"],
                    "persistent_keepalive_interval": 25}},
                  {{"tag": "p2", "address": "127.0.0.1", "port": {},
                    "public_key": "{pub_b}",
                    "persistent_keepalive_interval": 25}}
                ]
              }}],
              "outbounds": [{{"type": "direct", "tag": "direct"}}],
              "route": {{"final": {final_ref}}}
            }}"#,
            addr_a.port(),
            addr_b.port()
        )
    };
    async fn udp_echo(engine: &std::sync::Arc<Engine>) -> Vec<u8> {
        let target = Target {
            host: "10.0.0.1".into(),
            port: 5353,
            network: "udp".into(),
            inbound: "mixed-in".into(),
            meta: Default::default(),
        };
        let conn = engine.listen_packet(&target).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            conn.send_to(b"ping", &singbox::udp::UdpAddr::new("10.0.0.1", 5353))
                .await
                .unwrap();
            match tokio::time::timeout(Duration::from_secs(2), conn.recv_from()).await {
                Ok(Ok((_, payload))) => return payload,
                _ => assert!(std::time::Instant::now() < deadline, "udp echo timeout"),
            }
        }
    }

    // Plain reference: explicit table -> p1.
    let engine = Engine::new(option::parse(&config(r#""wg""#)).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(udp_echo(&engine).await, b"A:ping");
    drop(engine);

    // Tag-only peer selection.
    let engine = Engine::new(option::parse(&config(r#"{"tag": "wg", "peer": "p2"}"#)).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(udp_echo(&engine).await, b"B:ping");
    drop(engine);

    // Allowed+tag peer selection (outbound-only stack;
    // reply source is in-range and must return by flow).
    let engine = Engine::new(option::parse(&config(r#"{"tag": "wg", "peer": "p1"}"#)).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(udp_echo(&engine).await, b"A:ping");
}
