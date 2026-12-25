//! Tailcat loopback: own DERP service + tailcat inbound +
//! tailcat outbound in one engine (route rule sends inbound
//! flows direct, everything else through the tunnel).
//! TCP echo to an IPv4 target (NAT64 inside the tunnel),
//! UDP echo, server-own-address rewrite to ::1, and users
//! allowlist rejection (meow silently dropped, dial fails
//! after the 10s meow wait).
//! Reference: protocol/tailscale/tailcat_{inbound,outbound,
//! node,derp,disco,key}.go, option/tailcat.go.

#![allow(deprecated)]

use endpoint::tailcat::{
    address_for_key, disco_private_key, encode_key, generate_private_key, public_key,
};
use singbox::Engine;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "singbox-rust-tailcat-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn tls_inbound_json() -> String {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_lines: Vec<String> = cert.cert.pem().lines().map(str::to_string).collect();
    let key_lines: Vec<String> = cert
        .key_pair
        .serialize_pem()
        .lines()
        .map(str::to_string)
        .collect();
    format!(
        r#"{{"enabled":true,"server_name":"localhost","certificate":{},"key":{}}}"#,
        serde_json::to_string(&cert_lines).unwrap(),
        serde_json::to_string(&key_lines).unwrap()
    )
}

async fn echo_server(bind: &str) -> SocketAddr {
    let listener = TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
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

async fn udp_echo_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, src)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], src).await;
        }
    });
    addr
}

/// Start the own DERP service; returns (engine, addr).
async fn derp_service() -> (Arc<Engine>, SocketAddr) {
    let dir = temp_dir("derp");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "services": [
            {{"type": "derp", "tag": "derp", "listen": "127.0.0.1", "listen_port": 0,
              "config_path": {path:?}, "tls": {tls},
              "stun": {{"enabled": true, "listen": "127.0.0.1", "listen_port": 0}}}}
          ]
        }}"#,
        path = dir.join("derp.json").to_string_lossy(),
        tls = tls_inbound_json()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("derp").unwrap();
    (engine, addr)
}

fn derp_servers_json(addr: SocketAddr) -> String {
    format!(
        r#"[{{"server":"127.0.0.1","server_port":{},"stun_port":3478,
             "tls":{{"enabled":true,"insecure":true,"server_name":"localhost"}}}}]"#,
        addr.port()
    )
}

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00];
    match target.ip() {
        std::net::IpAddr::V4(ip) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        }
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.unwrap();
            len[0] as usize
        }
        other => panic!("socks reply atyp {other}"),
    };
    let mut rest = vec![0u8; addr_len + 2];
    stream.read_exact(&mut rest).await.unwrap();
    stream
}

#[tokio::test]
async fn tailcat_loopback_tcp_udp_and_allowlist() {
    let (_derp_engine, derp_addr) = derp_service().await;
    let echo = echo_server("127.0.0.1:0").await;
    let echo6 = echo_server("[::1]:0").await;
    let udp_echo = udp_echo_server().await;

    let server_private = generate_private_key();
    let server_public = public_key(&server_private);
    let server_disco_public = public_key(&disco_private_key(&server_private));
    let client_private = generate_private_key();
    let client_public = public_key(&client_private);

    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "inbounds": [
            {{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}},
            {{"type": "tailcat", "tag": "tailcat-in",
              "private_key": "{server_private}",
              "users": [{{"name": "alice", "public_key": "{client_public}"}}],
              "derp_servers": {derp}}}
          ],
          "outbounds": [
            {{"type": "tailcat", "tag": "proxy",
              "private_key": "{client_private}",
              "server_public_key": "{server_public}",
              "server_disco_key": "{server_disco}",
              "derp_servers": {derp}}},
            {{"type": "direct", "tag": "direct"}}
          ],
          "route": {{
            "rules": [{{"inbound": ["tailcat-in"], "outbound": "direct"}}],
            "final": "proxy"
          }}
        }}"#,
        server_private = encode_key(&server_private),
        client_public = encode_key(&client_public),
        client_private = encode_key(&client_private),
        server_public = encode_key(&server_public),
        server_disco = encode_key(&server_disco_public),
        derp = derp_servers_json(derp_addr),
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = addrs["in"];

    // TCP echo to IPv4 through the tunnel (NAT64 inside).
    let mut stream = socks5_connect(proxy, echo).await;
    stream.write_all(b"hello tailcat").await.unwrap();
    let mut got = [0u8; 13];
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_exact(&mut got),
    )
    .await
    .expect("tcp echo timeout")
    .unwrap();
    assert_eq!(&got, b"hello tailcat");
    drop(stream);

    // Server own ULA address rewrites to ::1.
    let server_addr = SocketAddr::new(
        std::net::IpAddr::V6(address_for_key(&server_public)),
        echo6.port(),
    );
    let mut stream = socks5_connect(proxy, server_addr).await;
    stream.write_all(b"own address").await.unwrap();
    let mut got = [0u8; 11];
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_exact(&mut got),
    )
    .await
    .expect("own-address echo timeout")
    .unwrap();
    assert_eq!(&got, b"own address");
    drop(stream);

    // UDP echo through the tunnel via socks5 UDP associate.
    let mut control = TcpStream::connect(proxy).await.unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    control.read_exact(&mut resp).await.unwrap();
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut head = [0u8; 10];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "udp associate failed: {head:?}");
    let relay = SocketAddr::from((
        [head[4], head[5], head[6], head[7]],
        u16::from_be_bytes([head[8], head[9]]),
    ));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0x00, 0x00, 0x00, 0x01];
    match udp_echo.ip() {
        std::net::IpAddr::V4(ip) => packet.extend_from_slice(&ip.octets()),
        _ => unreachable!(),
    }
    packet.extend_from_slice(&udp_echo.port().to_be_bytes());
    packet.extend_from_slice(b"udp tailcat");
    udp.send_to(&packet, relay).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(30), udp.recv_from(&mut buf))
        .await
        .expect("udp echo timeout")
        .unwrap();
    assert!(
        buf[..n].ends_with(b"udp tailcat"),
        "udp reply: {:?}",
        &buf[..n]
    );
    drop(control);

    // Allowlist rejection: an unknown client key meows,
    // gets no pong, and its dial fails (10s meow wait).
    let stranger_private = generate_private_key();
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "inbounds": [
            {{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}}
          ],
          "outbounds": [
            {{"type": "tailcat", "tag": "proxy",
              "private_key": "{stranger_private}",
              "server_public_key": "{server_public}",
              "server_disco_key": "{server_disco}",
              "derp_servers": {derp}}},
            {{"type": "direct", "tag": "direct"}}
          ],
          "route": {{"final": "proxy"}}
        }}"#,
        stranger_private = encode_key(&stranger_private),
        server_public = encode_key(&server_public),
        server_disco = encode_key(&server_disco_public),
        derp = derp_servers_json(derp_addr),
    );
    let stranger = Engine::new(option::parse(&config).unwrap());
    let addrs = stranger.start_inbounds().await.unwrap();
    let mut stream = TcpStream::connect(addrs["in"]).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match echo.ip() {
        std::net::IpAddr::V4(ip) => req.extend_from_slice(&ip.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_exact(&mut head),
    )
    .await
    {
        Ok(Ok(_)) => assert_ne!(head[1], 0x00, "stranger must not connect"),
        Ok(Err(_)) => {}
        Err(_) => panic!("stranger connect neither succeeded nor failed"),
    }
}
