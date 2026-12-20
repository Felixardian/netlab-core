//! WireGuard endpoint tests.
//!
//! Config validation references official `option/wireguard.go`,
//! `protocol/wireguard/endpoint.go` and
//! `transport/wireguard/endpoint.go`. The real-chain test runs a
//! self-implemented WireGuard peer (boringtun responder + smoltcp
//! inner stack, echo TCP/UDP) and drives it through sing-box JSON:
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
                   "public_key": "!!!", "reserved": [1, 2]}],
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
async fn wireguard_system_unimplemented_at_start() {
    let (_, client_priv, _) = keypair(3);
    let (_, _, peer_pub) = keypair(4);
    let json = format!(
        r#"{{
          "endpoints": [{{
            "type": "wireguard", "tag": "wg", "system": true, "name": "wg0",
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
    assert!(err.contains("system"), "{err}");
    assert!(!err.contains("on_demand"), "{err}");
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

struct PeerDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct PeerRx(Vec<u8>);
struct PeerTx<'a>(&'a mut VecDeque<Vec<u8>>);

impl smoltcp::phy::RxToken for PeerRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl smoltcp::phy::TxToken for PeerTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl smoltcp::phy::Device for PeerDevice {
    type RxToken<'a> = PeerRx;
    type TxToken<'a> = PeerTx<'a>;

    fn receive(
        &mut self,
        _t: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((PeerRx(packet), PeerTx(&mut self.tx)))
    }

    fn transmit(&mut self, _t: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(PeerTx(&mut self.tx))
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ip;
        caps.max_transmission_unit = 1408;
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps
    }
}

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
    use boringtun::noise::{Tunn, TunnResult};
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::socket::tcp;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};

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
        let mut device = PeerDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            smoltcp::time::Instant::from_millis(0),
        );
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 1));
        let mut sockets = SocketSet::new(Vec::new());
        let mut listener = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        listener
            .listen(IpListenEndpoint {
                addr: Some(IpAddress::v4(10, 0, 0, 1)),
                port: 8080,
            })
            .unwrap();
        let handle = sockets.add(listener);
        let started = std::time::Instant::now();
        let mut client_addr: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65536];
        let mut timer = tokio::time::interval(Duration::from_millis(200));
        loop {
            let now = smoltcp::time::Instant::from_millis(started.elapsed().as_millis() as i64);
            // Inner TCP echo.
            {
                let socket_tcp = sockets.get_mut::<tcp::Socket>(handle);
                if socket_tcp.can_recv() {
                    let mut data = vec![0u8; 4096];
                    if let Ok(n) = socket_tcp.recv_slice(&mut data) {
                        if n > 0 {
                            let _ = socket_tcp.send_slice(&data[..n]);
                        }
                    }
                }
            }
            iface.poll(now, &mut device, &mut sockets);
            while let Some(packet) = device.tx.pop_front() {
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
                                // Inner UDP echo on any port.
                                if packet.len() >= 28 && packet[9] == 17 {
                                    let ihl = (packet[0] & 0x0f) as usize * 4;
                                    let udp = &packet[ihl..];
                                    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
                                    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
                                    let reply = udp_reply_packet(
                                        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
                                        dst_port,
                                        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
                                        src_port,
                                        &udp[8..],
                                    );
                                    device.tx.push_back(reply);
                                } else {
                                    device.rx.push_back(packet);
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
