//! Endpoint long-tail tests: masque-client/server, openvpn,
//! openconnect, ikev2, tailscale.
//!
//! References (official sing-box): `option/{masque,openvpn,
//! openconnect,ikev2,tailscale}.go`, `protocol/{masque,openvpn,
//! openconnect,ikev2,tailscale}/`, `include/registry.go`.
//! Real-chain tests run both ends of this implementation (or a
//! mock peer speaking the documented wire format) through
//! sing-box JSON: mixed inbound -> selector -> endpoint ->
//! peer/server -> echo. UDP-bearing tests are gated like the
//! other UDP tests: `SINGBOX_RUST_UDP_TESTS=1` in CI, panic
//! (not skip) when unset.

use singbox::{Engine, Target};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn udp_gate() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
}

async fn spawn_tcp_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

async fn spawn_udp_echo() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    port
}

/// SOCKS5 connect through the mixed inbound to ip:port, then
/// echo-check the payload.
async fn socks_echo(mixed: std::net::SocketAddr, ip: [u8; 4], port: u16, payload: &[u8]) {
    let mut stream = TcpStream::connect(mixed).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut head))
        .await
        .expect("socks connect timeout")
        .unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .unwrap();
    assert_eq!(echoed, payload);
}

async fn udp_echo(engine: &std::sync::Arc<Engine>, host: &str, port: u16, payload: &[u8]) {
    let target = Target {
        host: host.into(),
        port,
        network: "udp".into(),
        inbound: "mixed-in".into(),
        meta: Default::default(),
    };
    let conn = engine.listen_packet(&target).await.unwrap();
    conn.send_to(payload, &singbox::udp::UdpAddr::new(host, port))
        .await
        .unwrap();
    let (src, echoed) = tokio::time::timeout(Duration::from_secs(30), conn.recv_from())
        .await
        .expect("udp echo timeout")
        .unwrap();
    assert_eq!(echoed, payload);
    assert_eq!(src.host, host);
    assert_eq!(src.port, port);
}

/// Port free for BOTH TCP and UDP. Several servers here bind
/// TCP on the same number (masque v1/v2, openvpn tcp); a
/// UDP-only probe can return a number another parallel test
/// already holds as a TCP listener (CI flake:
/// masque_http1_http2_real_chain "tcp listen: Address already
/// in use"), because ephemeral UDP allocation does not avoid
/// TCP listeners.
fn free_port() -> u16 {
    loop {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

#[test]
fn endpoint_config_validation_collects_problems() {
    // masque version 1/2/3 parse; version 4 rejected.
    let err = option::parse(
        r#"{"endpoints": [{"type": "masque-client", "tag": "m",
             "server": "example.com", "server_port": 443, "version": 4}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("version"), "{err}");

    // openconnect gp/fortinet/f5/pulse/nc flavors parse
    // (batch 13); unknown flavor is an explicit error.
    for flavor in ["gp", "fortinet", "f5", "pulse", "nc"] {
        option::parse(&format!(
            r#"{{"endpoints": [{{"type": "openconnect", "tag": "oc",
                 "server": "https://vpn.example.com", "flavor": "{flavor}"}}]}}"#
        ))
        .unwrap();
    }
    let err = option::parse(
        r#"{"endpoints": [{"type": "openconnect", "tag": "oc",
             "server": "https://vpn.example.com", "flavor": "bogus"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("flavor"), "{err}");

    // ikev2 tcp transport parses (batch 13).
    option::parse(
        r#"{"endpoints": [{"type": "ikev2-client", "tag": "i",
             "server": "vpn.example.com", "transport": "tcp"}]}"#,
    )
    .unwrap();

    // openvpn tls_crypt_v2 parses; unknown fields listed.
    let err = option::parse(
        r#"{"endpoints": [{"type": "openvpn-client", "tag": "o",
             "servers": [{"server": "vpn.example.com"}],
             "tls": {"control_wrap": {"type": "tls_crypt_v2"}},
             "bogus_field": 1}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(!err.contains("tls_crypt_v2"), "{err}");
    assert!(err.contains("bogus_field"), "{err}");

    // OpenConnect dtls_local_port and IKEv2 certificate/EAP
    // fields parse (runtime in dtls/ikev2_auth).
    option::parse(
        r#"{"endpoints": [{"type": "openconnect", "tag": "oc",
             "server": "https://vpn.example.com",
             "dtls_local_port": 8443}]}"#,
    )
    .unwrap();
    option::parse(
        r#"{"endpoints": [{"type": "ikev2-client", "tag": "i",
             "server": "vpn.example.com",
             "certificate": "ca-pem",
             "client_certificate": "client-pem",
             "client_key": "client-key",
             "eap_tls": {"identity": "alice",
                         "client_certificate": "c", "client_key": "k"}}]}"#,
    )
    .unwrap();
    option::parse(
        r#"{"endpoints": [{"type": "ikev2-server", "tag": "i",
             "certificate": "server-pem", "key": "server-key",
             "client_certificate": "ca-pem",
             "users": [{"username": "alice", "password": "secret"}],
             "eap_tls": {"client_certificate": "ca-pem"},
             "address": ["10.10.0.1/24"]}]}"#,
    )
    .unwrap();
    let err = option::parse(
        r#"{"endpoints": [{"type": "ikev2-client", "tag": "i",
             "server": "vpn.example.com",
             "eap_tls": {"bogus": 1}}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("eap_tls"), "{err}");

    // tailscale parses (runtime is the tsnet sidecar, see
    // crates/box/tests/tailscale.rs); relay fields are modeled, not
    // silently dropped.
    let options = option::parse(
        r#"{"endpoints": [{"type": "tailscale", "tag": "ts",
             "auth_key": "tskey-1", "hostname": "node",
             "relay_server_port": 41641,
             "relay_server_static_endpoints": ["203.0.113.7:41641"]}]}"#,
    )
    .unwrap();
    match &options.endpoints[0].kind {
        option::EndpointKind::Tailscale(ts) => {
            assert_eq!(ts.relay_server_port, Some(41641));
            assert_eq!(ts.relay_server_static_endpoints, ["203.0.113.7:41641"]);
        }
        other => panic!("expected tailscale endpoint, got {other:?}"),
    }
    assert!(option::parse(
        r#"{"endpoints": [{"type": "tailscale", "tag": "ts",
             "relay_server_static_endpoints": ["not-an-addr"]}]}"#
    )
    .unwrap_err()
    .to_string()
    .contains("relay_server_static_endpoints"));
}

#[test]
fn endpoint_device_fields_validation() {
    let parse_err = |json: &str| option::parse(json).unwrap_err().to_string();
    let wg = |extra: &str| {
        format!(
            r#"{{"endpoints": [{{"type": "wireguard", "tag": "wg",
             "address": ["10.0.0.2/24"],
             "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
             "peers": [{{"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                         "allowed_ips": ["0.0.0.0/0"]}}]{extra}}}]}}"#
        )
    };
    // Device common fields parse (EP1/EP2).
    option::parse(&wg(r#", "tcp_congestion_control": "reno", "gso": false,
            "inner_domain_resolver": {"server": "local"},
            "name": "wg0", "udp_mapping": "address_dependent",
            "udp_filtering": "address_and_port_dependent""#))
    .unwrap();
    // Empty/unknown tcp_congestion_control errors; network is
    // not a WireGuard field (EP1/EP4).
    assert!(parse_err(&wg(r#", "tcp_congestion_control": """#)).contains("tcp_congestion_control"));
    assert!(
        parse_err(&wg(r#", "tcp_congestion_control": "vegas""#)).contains("tcp_congestion_control")
    );
    assert!(parse_err(&wg(r#", "network": ["tcp"]"#)).contains("network"));

    // Server endpoints reject client-only fields (EP3).
    let err = parse_err(
        r#"{"endpoints": [{"type": "masque-server", "tag": "m",
             "listen_port": 443, "address": ["10.9.0.1/24"],
             "detour": "proxy", "on_demand": true}]}"#,
    );
    assert!(err.contains("on_demand"), "{err}");
    // Reserved user addresses parse on VPN servers (beta.4
    // VPNServerUser.address pools); out-of-pool rejects.
    option::parse(
        r#"{"endpoints": [{"type": "masque-server", "tag": "m",
             "listen_port": 443, "address": ["10.9.0.1/24"],
             "users": [{"username": "alice", "password": "secret",
                        "address": ["10.9.0.9"]}]}]}"#,
    )
    .unwrap();
    option::parse(
        r#"{"endpoints": [{"type": "openvpn-server", "tag": "o",
             "listen_port": 1194, "address": ["10.8.0.1/24"],
             "users": [{"username": "alice", "password": "secret",
                        "address": ["10.8.0.9"]}]}]}"#,
    )
    .unwrap();
    assert!(parse_err(
        r#"{"endpoints": [{"type": "openvpn-server", "tag": "o",
             "listen_port": 1194, "address": ["10.8.0.1/24"],
             "users": [{"username": "alice", "password": "secret",
                        "address": ["10.9.0.9"]}]}]}"#
    )
    .contains("address"));

    // MASQUE tuning is version-dependent (EP10); fields official
    // does not have are unknown.
    assert!(parse_err(
        r#"{"endpoints": [{"type": "masque-client", "tag": "m",
             "server": "example.com", "server_port": 443, "version": 1,
             "idle_timeout": "30s"}]}"#
    )
    .contains("idle_timeout"));
    assert!(parse_err(
        r#"{"endpoints": [{"type": "masque-client", "tag": "m",
             "server": "example.com", "server_port": 443, "version": 2,
             "initial_packet_size": 1252}]}"#
    )
    .contains("initial_packet_size"));
    assert!(parse_err(
        r#"{"endpoints": [{"type": "masque-client", "tag": "m",
             "server": "example.com", "server_port": 443,
             "max_concurrent_bidirectional_streams": 10}]}"#
    )
    .contains("max_concurrent_bidirectional_streams"));
    option::parse(
        r#"{"endpoints": [{"type": "masque-client", "tag": "m",
             "server": "example.com", "server_port": 443, "version": 3,
             "idle_timeout": "30s", "initial_packet_size": 1252,
             "h3_congestion_control": "none",
             "tcp_congestion_control": "cubic"}]}"#,
    )
    .unwrap();
    // h3_congestion_control requires HTTP/3 and a known value.
    assert!(parse_err(
        r#"{"endpoints": [{"type": "masque-client", "tag": "m",
             "server": "example.com", "server_port": 443, "version": 2,
             "h3_congestion_control": "bbr"}]}"#
    )
    .contains("h3_congestion_control"));
    assert!(parse_err(
        r#"{"endpoints": [{"type": "masque-client", "tag": "m",
             "server": "example.com", "server_port": 443,
             "h3_congestion_control": ""}]}"#
    )
    .contains("h3_congestion_control"));

    // OpenVPN servers[] replaces top-level server (EP9).
    option::parse(
        r#"{"endpoints": [{"type": "openvpn-client", "tag": "o",
             "remote_random": true,
             "servers": [{"server": "a.example.com", "server_port": 1194},
                         {"server": "b.example.com", "network": "tcp"}]}]}"#,
    )
    .unwrap();
    assert!(parse_err(
        r#"{"endpoints": [{"type": "openvpn-client", "tag": "o",
             "servers": [{"server": "a.example.com", "bogus": 1}]}]}"#
    )
    .contains("bogus"));

    // OpenConnect compression_mode enum (EP8); IKEv2
    // post_quantum enum before unimplemented (EP7).
    assert!(parse_err(
        r#"{"endpoints": [{"type": "openconnect", "tag": "oc",
             "server": "https://vpn.example.com",
             "compression_mode": "bogus"}]}"#
    )
    .contains("compression_mode"));
    option::parse(
        r#"{"endpoints": [{"type": "openconnect", "tag": "oc",
             "server": "https://vpn.example.com",
             "compression_disabled": true, "no_udp": true}]}"#,
    )
    .unwrap();
    assert!(parse_err(
        r#"{"endpoints": [{"type": "ikev2-client", "tag": "i",
             "server": "vpn.example.com", "post_quantum": "bogus"}]}"#
    )
    .contains("post_quantum"));
    // post_quantum preferred parses (batch 13 ML-KEM).
    option::parse(
        r#"{"endpoints": [{"type": "ikev2-client", "tag": "i",
             "server": "vpn.example.com", "post_quantum": "preferred"}]}"#,
    )
    .unwrap();
}

#[tokio::test]
async fn tailscale_start_errors_explicitly() {
    // system_interface is still unsupported and errors before
    // the sidecar library is even looked for. ssh_server and
    // taildrop are served by the Go sidecar (batch 135), so
    // they no longer appear in the unsupported list.
    let engine = Engine::new(
        option::parse(
            r#"{"endpoints": [{"type": "tailscale", "tag": "ts",
                 "system_interface": true, "ssh_server": true,
                 "taildrop_directory": "/tmp/drop"}]}"#,
        )
        .unwrap(),
    );
    let err = engine.start_endpoints().await.unwrap_err().to_string();
    assert!(err.contains("system_interface"), "{err}");
    assert!(!err.contains("ssh_server"), "{err}");
    // Without the sidecar library the start error names the
    // env override and the paths tried (skipped when a real
    // or mock library is configured for this test run).
    if std::env::var_os("SING_BOX_TSNET_LIB").is_none() {
        let engine = Engine::new(
            option::parse(r#"{"endpoints": [{"type": "tailscale", "tag": "ts"}]}"#).unwrap(),
        );
        if let Err(err) = engine.start_endpoints().await {
            let err = err.to_string();
            assert!(err.contains("SING_BOX_TSNET_LIB"), "{err}");
            assert!(err.contains("libsbtsnet"), "{err}");
        }
    }
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn masque_real_chain_tcp_and_udp_echo() {
    udp_gate();
    let echo_tcp = spawn_tcp_echo().await;
    let echo_udp = spawn_udp_echo().await;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let server_port = free_port();
    let server_json = serde_json::json!({
        "endpoints": [{
            "type": "masque-server", "tag": "masque-in",
            "listen": "127.0.0.1", "listen_port": server_port,
            "users": [{"username": "alice", "password": "secret"}],
            "address": ["10.9.0.1/24"],
            "advertise_routes": ["0.0.0.0/0"],
            "tls": {"enabled": true, "certificate": [cert_pem], "key": [key_pem]}
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();

    let client_json = format!(
        r#"{{
          "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                         "listen": "127.0.0.1", "listen_port": 0}}],
          "endpoints": [{{
            "type": "masque-client", "tag": "masque",
            "server": "127.0.0.1", "server_port": {server_port},
            "username": "alice", "password": "secret",
            "tls": {{"enabled": true, "insecure": true, "server_name": "localhost"}}
          }}],
          "outbounds": [{{"type": "selector", "tag": "proxy", "outbounds": ["masque"]}}],
          "route": {{"final": "proxy"}}
        }}"#
    );
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    let mixed = addrs["mixed-in"];

    socks_echo(mixed, [127, 0, 0, 1], echo_tcp, b"hello masque").await;
    udp_echo(&client, "127.0.0.1", echo_udp, b"masque-udp").await;
}

/// Mock AnyConnect gateway: XML aggregate auth + CSTP tunnel
/// (plus DTLS-PSK data channel when `dtls`), inner packets
/// bridged to an endpoint stack whose forwarder dials direct
/// (echo servers on 127.0.0.1). Returns the TCP port and a
/// counter of IP packets received over DTLS.
#[allow(deprecated)]
async fn spawn_openconnect_gateway(
    dtls: bool,
) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let dtls_packets = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dtls_packets_gateway = dtls_packets.clone();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    // Server-side inner stack (gateway 10.8.0.1/24).
    let server_engine: std::sync::Arc<dyn adapter::DialContext> = Engine::new(
        option::parse(
            r#"{"outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"final": "direct"}}"#,
        )
        .unwrap(),
    );
    let (packet_out_tx, mut packet_out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    let forwarder = endpoint::stack::Forwarder {
        engine: server_engine,
        inbound: "cstp-gateway".into(),
        udp_timeout: Duration::from_secs(60),
        udp_nat_max: 0,
        udp_mapping: endpoint::stack::nat_behavior(""),
        udp_filtering: endpoint::stack::nat_behavior(""),
        user_lookup: None,
        dst_rewrite: None,
        reply_source: None,
    };
    let (handle, inner_tx) = endpoint::stack::start_stack(
        "cstp-gateway".into(),
        vec![("10.8.0.1".parse().unwrap(), 24)],
        1400,
        Duration::from_secs(60),
        Some(forwarder),
        packet_out_tx,
        endpoint::stack::StackOptions::default(),
    )
    .unwrap();

    tokio::spawn(async move {
        let _handle = handle;
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        let mut buffer: Vec<u8> = Vec::new();
        let mut dtls_ready: Option<
            tokio::sync::oneshot::Receiver<(
                endpoint::dtls::UdpServerPeer,
                endpoint::dtls::DtlsSession,
            )>,
        > = None;
        // HTTP phase: init -> auth-request, auth-reply -> complete,
        // CONNECT -> tunnel.
        loop {
            // Read one HTTP request (head + content-length body).
            let head_end = loop {
                if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                    break index;
                }
                let mut chunk = [0u8; 8192];
                let n = tls.read(&mut chunk).await.unwrap();
                assert!(n > 0, "gateway: client closed during auth");
                buffer.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
            let content_length: usize = head
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse().ok())
                })
                .unwrap_or(0);
            while buffer.len() < head_end + 4 + content_length {
                let mut chunk = [0u8; 8192];
                let n = tls.read(&mut chunk).await.unwrap();
                buffer.extend_from_slice(&chunk[..n]);
            }
            let body =
                String::from_utf8_lossy(&buffer[head_end + 4..head_end + 4 + content_length])
                    .into_owned();
            buffer.drain(..head_end + 4 + content_length);
            if head.starts_with("CONNECT ") {
                assert!(head.contains("Cookie: webvpn=test-cookie"), "{head}");
                let mut response = "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.8.0.2\r\nX-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-MTU: 1400\r\nX-CSTP-DPD: 30\r\nX-CSTP-Keepalive: 20\r\n".to_string();
                if dtls {
                    assert!(head.contains("X-DTLS-CipherSuite: PSK-NEGOTIATE"), "{head}");
                    // PSK from the CSTP TLS exporter, DTLS server
                    // on a UDP socket (draft-mavrogiannopoulos-
                    // openconnect).
                    let mut psk = [0u8; 32];
                    tls.get_ref()
                        .1
                        .export_keying_material(&mut psk, b"EXPORTER-openconnect-psk", None)
                        .unwrap();
                    let udp = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    let dtls_port = udp.local_addr().unwrap().port();
                    let app_id = [0x5au8; 16];
                    response += &format!(
                        "X-DTLS-CipherSuite: PSK-NEGOTIATE\r\nX-DTLS-Port: {dtls_port}\r\nX-DTLS-App-ID: {}\r\nX-DTLS-DPD: 30\r\nX-DTLS-Keepalive: 20\r\n",
                        app_id.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    );
                    let transport = endpoint::dtls::UdpServerPeer::new(udp);
                    let (dtls_tx, dtls_rx) = tokio::sync::oneshot::channel::<(
                        endpoint::dtls::UdpServerPeer,
                        endpoint::dtls::DtlsSession,
                    )>();
                    dtls_ready = Some(dtls_rx);
                    tokio::spawn(async move {
                        let (session, session_id, _identity) = endpoint::dtls::server_handshake(
                            &transport,
                            &psk,
                            endpoint::dtls::DtlsCipher::Aes128GcmSha256,
                            Duration::from_secs(10),
                        )
                        .await
                        .unwrap();
                        assert_eq!(session_id, app_id);
                        let _ = dtls_tx.send((transport, session));
                    });
                }
                response += "\r\n";
                tls.write_all(response.as_bytes()).await.unwrap();
                break;
            }
            assert!(head.starts_with("POST "), "{head}");
            if body.contains("type=\"init\"") {
                let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><config-auth client=\"vpn\" type=\"auth-request\"><opaque>opaque-state</opaque><auth id=\"main\"><message>Please enter your username and password</message><form action=\"/+webvpn+/index.html\" method=\"post\"><input label=\"Username:\" name=\"username\" type=\"text\"/><input label=\"Password:\" name=\"password\" type=\"password\"/><select label=\"Group:\" name=\"group_list\"><option>GroupA</option><option>GroupB</option></select></form></auth></config-auth>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{xml}",
                    xml.len()
                );
                tls.write_all(response.as_bytes()).await.unwrap();
            } else if body.contains("type=\"auth-reply\"") {
                assert!(body.contains("<username>alice</username>"), "{body}");
                assert!(body.contains("<password>secret</password>"), "{body}");
                assert!(
                    body.contains("<group-select>GroupB</group-select>"),
                    "{body}"
                );
                assert!(body.contains("<opaque>opaque-state</opaque>"), "{body}");
                let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><config-auth client=\"vpn\" type=\"complete\"><auth id=\"success\"><message>success</message></auth></config-auth>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nSet-Cookie: webvpn=test-cookie; path=/; secure\r\nContent-Length: {}\r\n\r\n{xml}",
                    xml.len()
                );
                tls.write_all(response.as_bytes()).await.unwrap();
            } else {
                panic!("gateway: unexpected auth body: {body}");
            }
        }
        // CSTP phase.
        fn frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0x53, 0x54, 0x46, 0x01];
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.push(frame_type);
            out.push(0x00);
            out.extend_from_slice(payload);
            out
        }
        let mut dtls_channel: Option<(endpoint::dtls::UdpServerPeer, endpoint::dtls::DtlsSession)> =
            None;
        let mut dtls_buf = vec![0u8; 65536];
        loop {
            if dtls_channel.is_none() {
                if let Some(receiver) = &mut dtls_ready {
                    if let Ok(channel) = receiver.try_recv() {
                        dtls_channel = Some(channel);
                    }
                }
            }
            while buffer.len() >= 8 {
                let len = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
                if buffer.len() < 8 + len {
                    break;
                }
                let frame_type = buffer[6];
                let payload = buffer[8..8 + len].to_vec();
                buffer.drain(..8 + len);
                match frame_type {
                    0x00 => {
                        let _ = inner_tx.send(payload).await;
                    }
                    0x03 => {
                        let _ = tls.write_all(&frame(0x04, &payload)).await;
                    }
                    0x05 => return,
                    _ => {}
                }
            }
            let mut chunk = [0u8; 16384];
            tokio::select! {
                // Wake periodically until the DTLS handshake
                // channel is picked up: client data arrives
                // only over DTLS, so without this the gateway
                // deadlocks waiting on CSTP.
                _ = tokio::time::sleep(Duration::from_millis(50)),
                    if dtls_channel.is_none() && dtls_ready.is_some() => {}
                read = tls.read(&mut chunk) => {
                    match read {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                    }
                }
                packet = packet_out_rx.recv() => {
                    match packet {
                        Some(packet) => {
                            // Prefer DTLS once established.
                            let mut sent = false;
                            if let Some((transport, session)) = &mut dtls_channel {
                                use endpoint::dtls::DtlsTransport as _;
                                let mut payload = vec![0x00u8];
                                payload.extend_from_slice(&packet);
                                let record = session.encrypt_application(&payload);
                                sent = transport.send(&record).await.is_ok();
                            }
                            if !sent && tls.write_all(&frame(0x00, &packet)).await.is_err() {
                                return;
                            }
                        }
                        None => return,
                    }
                }
                read = async {
                    match &dtls_channel {
                        Some((transport, _)) => {
                            use endpoint::dtls::DtlsTransport as _;
                            transport.recv(&mut dtls_buf).await
                        }
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok(n) = read {
                        let records = match &mut dtls_channel {
                            Some((_, session)) => session.decrypt_datagram(&dtls_buf[..n]),
                            None => Vec::new(),
                        };
                        for (content_type, payload) in records {
                            if content_type == 23 && payload.first() == Some(&0x00) {
                                dtls_packets_gateway
                                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                let _ = inner_tx.send(payload[1..].to_vec()).await;
                            } else if content_type == 23 && payload.first() == Some(&0x03) {
                                if let Some((transport, session)) = &mut dtls_channel {
                                    use endpoint::dtls::DtlsTransport as _;
                                    let record = session.encrypt_application(&[0x04]);
                                    let _ = transport.send(&record).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    (port, dtls_packets)
}

#[tokio::test]
async fn openconnect_cstp_real_chain_tcp_and_udp_echo() {
    let echo_tcp = spawn_tcp_echo().await;
    let echo_udp = spawn_udp_echo().await;
    let (gateway_port, _) = spawn_openconnect_gateway(false).await;
    let json = format!(
        r#"{{
          "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                         "listen": "127.0.0.1", "listen_port": 0}}],
          "endpoints": [{{
            "type": "openconnect", "tag": "oc",
            "server": "https://127.0.0.1:{gateway_port}/grouppath",
            "username": "alice", "password": "secret",
            "auth_group": "GroupB",
            "tls": {{"insecure": true, "server_name": "localhost"}}
          }}],
          "outbounds": [{{"type": "selector", "tag": "proxy", "outbounds": ["oc"]}}],
          "route": {{"final": "proxy"}}
        }}"#
    );
    let client = std::sync::Arc::new(Engine::new(option::parse(&json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    let mixed = addrs["mixed-in"];
    socks_echo(mixed, [127, 0, 0, 1], echo_tcp, b"hello cstp").await;
    // UDP relay needs real UDP sockets (sandbox forbids sendto);
    // CI runs it with SINGBOX_RUST_UDP_TESTS=1.
    if std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref() == Ok("1") {
        udp_echo(&client, "127.0.0.1", echo_udp, b"cstp-udp").await;
    }
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn ikev2_real_chain_tcp_and_udp_echo() {
    udp_gate();
    let echo_tcp = spawn_tcp_echo().await;
    let echo_udp = spawn_udp_echo().await;
    let server_port = free_port();
    let server_json = format!(
        r#"{{
          "endpoints": [{{
            "type": "ikev2-server", "tag": "ike-in",
            "listen": "127.0.0.1", "listen_port": {server_port},
            "pre_shared_key": "shared-secret",
            "ike_lifetime": "5s", "child_lifetime": "3s",
            "local_id": "vpn.example.com",
            "address": ["10.10.0.1/24"],
            "advertise_routes": ["0.0.0.0/0"],
            "dns": ["1.1.1.1"]
          }}],
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"final": "direct"}}
        }}"#
    );
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();

    let client_json = format!(
        r#"{{
          "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                         "listen": "127.0.0.1", "listen_port": 0}}],
          "endpoints": [{{
            "type": "ikev2-client", "tag": "ike",
            "server": "127.0.0.1", "server_port": {server_port},
            "transport": "udp_encapsulation",
            "pre_shared_key": "shared-secret",
            "ike_lifetime": "6s", "child_lifetime": "4s",
            "local_id": "client.example.com",
            "remote_id": "vpn.example.com"
          }}],
          "outbounds": [{{"type": "selector", "tag": "proxy", "outbounds": ["ike"]}}],
          "route": {{"final": "proxy"}}
        }}"#
    );
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    let mixed = addrs["mixed-in"];
    socks_echo(mixed, [127, 0, 0, 1], echo_tcp, b"hello ikev2").await;
    udp_echo(&client, "127.0.0.1", echo_udp, b"ikev2-udp").await;
    // Both ends locally initiate Child (3s/4s) and IKE
    // (5s/6s) rekeys; MOBIKE is negotiated in IKE_AUTH.
    // Data plane must survive the rekey rounds.
    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
    socks_echo(mixed, [127, 0, 0, 1], echo_tcp, b"hello after rekey").await;
    udp_echo(&client, "127.0.0.1", echo_udp, b"ikev2-after-rekey").await;
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn openconnect_dtls_real_chain_tcp_echo() {
    udp_gate();
    let echo_tcp = spawn_tcp_echo().await;
    let (gateway_port, dtls_packets) = spawn_openconnect_gateway(true).await;
    let json = format!(
        r#"{{
          "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                         "listen": "127.0.0.1", "listen_port": 0}}],
          "endpoints": [{{
            "type": "openconnect", "tag": "oc",
            "server": "https://127.0.0.1:{gateway_port}/grouppath",
            "username": "alice", "password": "secret",
            "auth_group": "GroupB",
            "tls": {{"insecure": true, "server_name": "localhost"}}
          }}],
          "outbounds": [{{"type": "selector", "tag": "proxy", "outbounds": ["oc"]}}],
          "route": {{"final": "proxy"}}
        }}"#
    );
    let client = std::sync::Arc::new(Engine::new(option::parse(&json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    let mixed = addrs["mixed-in"];
    socks_echo(mixed, [127, 0, 0, 1], echo_tcp, b"hello dtls").await;
    // Data must actually have flowed over the DTLS channel,
    // not silently fallen back to CSTP.
    assert!(
        dtls_packets.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "no IP packets received over DTLS"
    );
}

/// CA + server (vpn.example.com) + client (client.example.com)
/// PEM material for IKEv2 certificate/EAP tests.
fn ikev2_test_pki() -> (String, String, String, String, String) {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "IKEv2 Test CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let make_leaf = |name: &str, usage: rcgen::ExtendedKeyUsagePurpose| {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.extended_key_usages = vec![usage];
        let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
        (cert.pem(), key.serialize_pem())
    };
    let (server_cert, server_key) = make_leaf(
        "vpn.example.com",
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client_cert, client_key) = make_leaf(
        "client.example.com",
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    (
        ca_cert.pem(),
        server_cert,
        server_key,
        client_cert,
        client_key,
    )
}

async fn run_ikev2_auth_pair(server_auth: serde_json::Value, client_auth: serde_json::Value) {
    let echo_tcp = spawn_tcp_echo().await;
    let echo_udp = spawn_udp_echo().await;
    let server_port = free_port();
    let mut server_endpoint = serde_json::json!({
        "type": "ikev2-server", "tag": "ike-in",
        "listen": "127.0.0.1", "listen_port": server_port,
        "local_id": "vpn.example.com",
        "address": ["10.10.0.1/24"],
        "advertise_routes": ["0.0.0.0/0"],
        "dns": ["1.1.1.1"]
    });
    server_endpoint
        .as_object_mut()
        .unwrap()
        .extend(server_auth.as_object().unwrap().clone());
    let server_json = serde_json::json!({
        "endpoints": [server_endpoint],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();

    let mut client_endpoint = serde_json::json!({
        "type": "ikev2-client", "tag": "ike",
        "server": "127.0.0.1", "server_port": server_port,
        "transport": "udp_encapsulation",
        "local_id": "client.example.com",
        "remote_id": "vpn.example.com"
    });
    client_endpoint
        .as_object_mut()
        .unwrap()
        .extend(client_auth.as_object().unwrap().clone());
    let client_json = serde_json::json!({
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 0}],
        "endpoints": [client_endpoint],
        "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": ["ike"]}],
        "route": {"final": "proxy"}
    })
    .to_string();
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    let mixed = addrs["mixed-in"];
    socks_echo(mixed, [127, 0, 0, 1], echo_tcp, b"hello ikev2 auth").await;
    udp_echo(&client, "127.0.0.1", echo_udp, b"ikev2-auth-udp").await;
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn ikev2_certificate_auth_real_chain() {
    udp_gate();
    let (ca, server_cert, server_key, client_cert, client_key) = ikev2_test_pki();
    run_ikev2_auth_pair(
        serde_json::json!({
            "certificate": server_cert, "key": server_key,
            "client_certificate": ca
        }),
        serde_json::json!({
            "certificate": ca,
            "client_certificate": client_cert, "client_key": client_key
        }),
    )
    .await;
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn ikev2_eap_mschapv2_real_chain() {
    udp_gate();
    let (ca, server_cert, server_key, _, _) = ikev2_test_pki();
    run_ikev2_auth_pair(
        serde_json::json!({
            "certificate": server_cert, "key": server_key,
            "users": [{"username": "alice", "password": "secret"}]
        }),
        serde_json::json!({
            "certificate": ca,
            "username": "alice", "password": "secret"
        }),
    )
    .await;
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn ikev2_eap_tls_real_chain() {
    udp_gate();
    let (ca, server_cert, server_key, client_cert, client_key) = ikev2_test_pki();
    run_ikev2_auth_pair(
        serde_json::json!({
            "certificate": server_cert, "key": server_key,
            "eap_tls": {"client_certificate": ca}
        }),
        serde_json::json!({
            "certificate": ca,
            "eap_tls": {
                "identity": "client.example.com",
                "server_name": "vpn.example.com",
                "certificate": ca,
                "client_certificate": client_cert,
                "client_key": client_key
            }
        }),
    )
    .await;
}

fn static_key_lines() -> Vec<String> {
    // Deterministic 256-byte static key as hex lines.
    let bytes: Vec<u8> = (0..256).map(|i| (i * 7 + 3) as u8).collect();
    bytes
        .chunks(16)
        .map(|chunk| chunk.iter().map(|b| format!("{b:02x}")).collect())
        .collect()
}

#[tokio::test]
async fn openvpn_static_key_tcp_real_chain() {
    let echo_tcp = spawn_tcp_echo().await;
    let server_port = free_port();
    let key = static_key_lines();
    let server_json = serde_json::json!({
        "endpoints": [{
            "type": "openvpn-server", "tag": "ovpn-in",
            "listen": "127.0.0.1", "listen_port": server_port,
            "mode": "static_key", "network": "tcp",
            "address": ["10.11.0.1/24"], "peer_address": "10.11.0.2",
            "static_key": key, "key_direction": "server",
            "cipher": "AES-256-CBC", "auth": "SHA256"
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let client_json = serde_json::json!({
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 0}],
        "endpoints": [{
            "type": "openvpn-client", "tag": "ovpn",
            "server": "127.0.0.1", "server_port": server_port,
            "mode": "static_key", "network": "tcp",
            "address": ["10.11.0.2/24"], "peer_address": "10.11.0.1",
            "static_key": static_key_lines(), "key_direction": "client",
            "cipher": "AES-256-CBC", "auth": "SHA256"
        }],
        "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": ["ovpn"]}],
        "route": {"final": "proxy"}
    })
    .to_string();
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    socks_echo(addrs["mixed-in"], [127, 0, 0, 1], echo_tcp, b"hello static").await;
}

#[tokio::test]
async fn openvpn_tls_tcp_real_chain() {
    let echo_tcp = spawn_tcp_echo().await;
    let echo_udp = spawn_udp_echo().await;
    let server_port = free_port();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let server_json = serde_json::json!({
        "endpoints": [{
            "type": "openvpn-server", "tag": "ovpn-in",
            "listen": "127.0.0.1", "listen_port": server_port,
            "network": "tcp",
            "address": ["10.12.0.1/24"],
            "users": [{"username": "alice", "password": "secret"}],
            "tls": {"certificate": [cert_pem], "key": [key_pem],
                    "control_wrap": {"type": "tls_crypt",
                                     "key": static_key_lines()}}
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let client_json = serde_json::json!({
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 0}],
        "endpoints": [{
            "type": "openvpn-client", "tag": "ovpn",
            "server": "127.0.0.1", "server_port": server_port,
            "network": "tcp",
            "username": "alice", "password": "secret",
            "tls": {"server_name": "localhost",
                    "certificate": [cert_pem],
                    "control_wrap": {"type": "tls_crypt",
                                     "key": static_key_lines()}}
        }],
        "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": ["ovpn"]}],
        "route": {"final": "proxy"}
    })
    .to_string();
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    socks_echo(
        addrs["mixed-in"],
        [127, 0, 0, 1],
        echo_tcp,
        b"hello openvpn tls",
    )
    .await;
    if std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref() == Ok("1") {
        udp_echo(&client, "127.0.0.1", echo_udp, b"ovpn-udp").await;
    }
}

#[tokio::test]
#[ignore = "real UDP loopback; CI runs with SINGBOX_RUST_UDP_TESTS=1"]
async fn openvpn_tls_udp_real_chain() {
    udp_gate();
    let echo_tcp = spawn_tcp_echo().await;
    let echo_udp = spawn_udp_echo().await;
    let server_port = free_port();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let server_json = serde_json::json!({
        "endpoints": [{
            "type": "openvpn-server", "tag": "ovpn-in",
            "listen": "127.0.0.1", "listen_port": server_port,
            "address": ["10.13.0.1/24"],
            "tls": {"certificate": [cert_pem], "key": [key_pem],
                    "control_wrap": {"type": "tls_auth",
                                     "key": static_key_lines(),
                                     "direction": "server"}}
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();

    let client_json = serde_json::json!({
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 0}],
        "endpoints": [{
            "type": "openvpn-client", "tag": "ovpn",
            "server": "127.0.0.1", "server_port": server_port,
            // Config credentials: without a username the
            // client stays auth-pending (see tls-crypt-v2).
            "username": "alice", "password": "secret",
            "tls": {"server_name": "localhost",
                    "certificate": [cert_pem],
                    "control_wrap": {"type": "tls_auth",
                                     "key": static_key_lines(),
                                     "direction": "client"}}
        }],
        "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": ["ovpn"]}],
        "route": {"final": "proxy"}
    })
    .to_string();
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    socks_echo(
        addrs["mixed-in"],
        [127, 0, 0, 1],
        echo_tcp,
        b"hello openvpn udp",
    )
    .await;
    udp_echo(&client, "127.0.0.1", echo_udp, b"ovpn-udp").await;
}

fn pem_lines(kind: &str, der: &[u8]) -> Vec<String> {
    fn b64(data: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut buf = [0u8; 3];
            buf[..chunk.len()].copy_from_slice(chunk);
            let n = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(TABLE[(n >> (18 - 6 * i)) as usize & 63] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }
    let mut lines = vec![format!("-----BEGIN {kind}-----")];
    let encoded = b64(der);
    for chunk in encoded.as_bytes().chunks(64) {
        lines.push(String::from_utf8_lossy(chunk).into_owned());
    }
    lines.push(format!("-----END {kind}-----"));
    lines
}

#[tokio::test]
async fn openvpn_tls_crypt_v2_real_chain() {
    use aes::cipher::{BlockEncrypt, KeyInit};
    use sha2::Digest;
    fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut block = [0u8; 64];
        block[..key.len()].copy_from_slice(key);
        let inner: Vec<u8> = block
            .iter()
            .map(|b| b ^ 0x36)
            .chain(data.iter().copied())
            .collect();
        let inner_hash = sha2::Sha256::digest(&inner);
        let outer: Vec<u8> = block
            .iter()
            .map(|b| b ^ 0x5c)
            .chain(inner_hash.iter().copied())
            .collect();
        sha2::Sha256::digest(&outer).to_vec()
    }
    // Server key 128B; client material 256B; wrapped key per
    // sing-openvpn unwrapTLSCryptV2ClientKey.
    let server_key: Vec<u8> = (0..128).map(|i| (i * 5 + 1) as u8).collect();
    let client_material: Vec<u8> = (0..256).map(|i| (i * 11 + 7) as u8).collect();
    let wrapped_len = (32 + client_material.len() + 2) as u16;
    let mut mac_data = wrapped_len.to_be_bytes().to_vec();
    mac_data.extend_from_slice(&client_material);
    let tag = hmac_sha256(&server_key[64..96], &mac_data);
    let mut ciphertext = Vec::new();
    let start = u128::from_be_bytes(tag[..16].try_into().unwrap());
    for (counter, chunk) in (start..).zip(client_material.chunks(16)) {
        let mut block = counter.to_be_bytes();
        aes::Aes256::new(server_key[..32].into()).encrypt_block((&mut block).into());
        for (i, byte) in chunk.iter().enumerate() {
            ciphertext.push(byte ^ block[i]);
        }
    }
    let mut wrapped = tag;
    wrapped.extend_from_slice(&ciphertext);
    wrapped.extend_from_slice(&wrapped_len.to_be_bytes());
    let mut client_key_der = client_material;
    client_key_der.extend_from_slice(&wrapped);

    let echo_tcp = spawn_tcp_echo().await;
    let server_port = free_port();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let server_json = serde_json::json!({
        "endpoints": [{
            "type": "openvpn-server", "tag": "ovpn-in",
            "listen": "127.0.0.1", "listen_port": server_port,
            "network": "tcp",
            "address": ["10.14.0.1/24"],
            "tls": {"certificate": [cert_pem], "key": [key_pem],
                    "control_wrap": {"type": "tls_crypt_v2",
                                     "key": pem_lines("OpenVPN tls-crypt-v2 server key", &server_key)}}
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let client_json = serde_json::json!({
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 0}],
        "endpoints": [{
            "type": "openvpn-client", "tag": "ovpn",
            "server": "127.0.0.1", "server_port": server_port,
            "network": "tcp",
            // Config credentials: without a username the
            // client stays auth-pending waiting for an
            // interactive challenge response and never
            // connects.
            "username": "alice", "password": "secret",
            "tls": {"server_name": "localhost",
                    "certificate": [cert_pem],
                    "control_wrap": {"type": "tls_crypt_v2",
                                     "key": pem_lines("OpenVPN tls-crypt-v2 client key", &client_key_der)}}
        }],
        "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": ["ovpn"]}],
        "route": {"final": "proxy"}
    })
    .to_string();
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    socks_echo(
        addrs["mixed-in"],
        [127, 0, 0, 1],
        echo_tcp,
        b"hello tls-crypt-v2",
    )
    .await;
}

#[tokio::test]
async fn masque_http1_http2_real_chain() {
    for version in [1, 2] {
        let echo_tcp = spawn_tcp_echo().await;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let server_port = free_port();
        let server_json = serde_json::json!({
            "endpoints": [{
                "type": "masque-server", "tag": "masque-in",
                "listen": "127.0.0.1", "listen_port": server_port,
                "version": [version],
                "users": [{"username": "alice", "password": "secret"}],
                "address": ["10.9.0.1/24"],
                "tls": {"enabled": true, "certificate": [cert_pem], "key": [key_pem]}
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string();
        let server = Engine::new(option::parse(&server_json).unwrap());
        server.start_endpoints().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let client_json = format!(
            r#"{{
              "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                             "listen": "127.0.0.1", "listen_port": 0}}],
              "endpoints": [{{
                "type": "masque-client", "tag": "masque",
                "server": "127.0.0.1", "server_port": {server_port},
                "version": {version},
                "username": "alice", "password": "secret",
                "tls": {{"enabled": true, "insecure": true, "server_name": "localhost"}}
              }}],
              "outbounds": [{{"type": "selector", "tag": "proxy", "outbounds": ["masque"]}}],
              "route": {{"final": "proxy"}}
            }}"#
        );
        let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
        let addrs = client.start_inbounds().await.unwrap();
        socks_echo(
            addrs["mixed-in"],
            [127, 0, 0, 1],
            echo_tcp,
            format!("hello masque v{version}").as_bytes(),
        )
        .await;
    }
}

/// Plain HTTP/1.1 MASQUE (no TLS either side, EP11) reached via
/// version fallback from HTTP/2 without TLS (EP10).
#[tokio::test]
async fn masque_plain_http1_via_version_fallback() {
    let echo_tcp = spawn_tcp_echo().await;
    let server_port = free_port();
    let server_json = serde_json::json!({
        "endpoints": [{
            "type": "masque-server", "tag": "masque-in",
            "listen": "127.0.0.1", "listen_port": server_port,
            "version": [1],
            "users": [{"username": "alice", "password": "secret",
                       "address": ["10.9.0.9"]}],
            "address": ["10.9.0.1/24"]
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let client_json = format!(
        r#"{{
          "inbounds": [{{"type": "mixed", "tag": "mixed-in",
                         "listen": "127.0.0.1", "listen_port": 0}}],
          "endpoints": [{{
            "type": "masque-client", "tag": "masque",
            "server": "127.0.0.1", "server_port": {server_port},
            "version": 2,
            "username": "alice", "password": "secret"
          }}],
          "outbounds": [{{"type": "selector", "tag": "proxy", "outbounds": ["masque"]}}],
          "route": {{"final": "proxy"}}
        }}"#
    );
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    socks_echo(
        addrs["mixed-in"],
        [127, 0, 0, 1],
        echo_tcp,
        b"hello plain masque",
    )
    .await;
}

// EP9: renegotiation soft-reset rekey (client-initiated every
// 1s) keeps the session alive; route_no_pull accepted; server
// push.dns_servers metadata accepted and pushed.
#[tokio::test]
async fn openvpn_renegotiation_route_no_pull_real_chain() {
    let echo_tcp = spawn_tcp_echo().await;
    let server_port = free_port();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let server_json = serde_json::json!({
        "endpoints": [{
            "type": "openvpn-server", "tag": "ovpn-in",
            "listen": "127.0.0.1", "listen_port": server_port,
            "network": "tcp",
            "address": ["10.14.0.1/24"],
            "users": [{"username": "alice", "password": "secret"}],
            "push": {
                "routes": ["192.168.99.0/24"],
                "dns_servers": [{
                    "priority": 0,
                    "addresses": ["10.14.0.53"],
                    "resolve_domains": ["corp.example"],
                    "dnssec": "optional",
                    "transport": "dot",
                    "sni": "dns.corp.example"
                }]
            },
            "tls": {"certificate": [cert_pem], "key": [key_pem]}
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let server = Engine::new(option::parse(&server_json).unwrap());
    server.start_endpoints().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let client_json = serde_json::json!({
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 0}],
        "endpoints": [{
            "type": "openvpn-client", "tag": "ovpn",
            "server": "127.0.0.1", "server_port": server_port,
            "network": "tcp",
            "username": "alice", "password": "secret",
            "route_no_pull": true,
            "renegotiate_interval": "1s",
            "tls": {"server_name": "localhost",
                    "certificate": [cert_pem]}
        }],
        "outbounds": [{"type": "selector", "tag": "proxy", "outbounds": ["ovpn"]}],
        "route": {"final": "proxy"}
    })
    .to_string();
    let client = std::sync::Arc::new(Engine::new(option::parse(&client_json).unwrap()));
    let addrs = client.start_inbounds().await.unwrap();
    socks_echo(addrs["mixed-in"], [127, 0, 0, 1], echo_tcp, b"before rekey").await;
    // At least two renegotiations (1s interval) must not kill
    // the session: data still flows on the newest key.
    tokio::time::sleep(Duration::from_millis(2600)).await;
    socks_echo(addrs["mixed-in"], [127, 0, 0, 1], echo_tcp, b"after rekey").await;
}

// EP9/OUT-14 config surface: renegotiate_* and push.dns_servers
// metadata parse; invalid metadata and static_key renegotiation
// error explicitly; http udp_fast_open parses.
#[test]
fn ep9_out14_config_surface() {
    let ok = serde_json::json!({
        "endpoints": [{
            "type": "openvpn-server", "tag": "s",
            "address": ["10.0.0.1/24"],
            "renegotiate_interval": "30m",
            "renegotiate_bytes": 1000000,
            "renegotiate_packets": 10000,
            "push": {"dns_servers": [{
                "priority": 1, "addresses": ["10.0.0.53:5353"],
                "resolve_domains": ["corp.example"],
                "dnssec": "yes", "transport": "doh", "sni": "dns.example"
            }]}
        }],
        "outbounds": [{
            "type": "http", "tag": "h", "server": "127.0.0.1",
            "server_port": 443, "version": 1, "udp_fast_open": true
        }]
    })
    .to_string();
    option::parse(&ok).unwrap();

    for (name, config) in [
        (
            "bad dnssec enum",
            serde_json::json!({"endpoints": [{
                "type": "openvpn-server", "tag": "s",
                "address": ["10.0.0.1/24"],
                "push": {"dns_servers": [{
                    "addresses": ["10.0.0.53"], "dnssec": "maybe"
                }]}
            }]}),
        ),
        (
            "bad dns address",
            serde_json::json!({"endpoints": [{
                "type": "openvpn-server", "tag": "s",
                "address": ["10.0.0.1/24"],
                "push": {"dns_servers": [{"addresses": ["not-an-ip"]}]}
            }]}),
        ),
        (
            "empty dns addresses",
            serde_json::json!({"endpoints": [{
                "type": "openvpn-server", "tag": "s",
                "address": ["10.0.0.1/24"],
                "push": {"dns_servers": [{"priority": 0}]}
            }]}),
        ),
        (
            "bad renegotiate interval",
            serde_json::json!({"endpoints": [{
                "type": "openvpn-client", "tag": "c",
                "server": "127.0.0.1", "renegotiate_interval": "soon"
            }]}),
        ),
    ] {
        assert!(option::parse(&config.to_string()).is_err(), "{name}");
    }
}

#[tokio::test]
async fn endpoint_lazy_start_circular_detour_fails_fast() {
    // adapter/endpoint/startup.go: a cold-start dial that
    // waits on its own endpoint (directly or transitively)
    // fails fast naming the cycle instead of deadlocking
    // on the registry lock across construction.
    for (name, endpoints) in [
        (
            "self",
            r#"[{"type": "masque-client", "tag": "a", "version": 1,
                 "server": "127.0.0.1", "server_port": 9,
                 "detour": "a"}]"#,
        ),
        (
            "transitive",
            r#"[{"type": "masque-client", "tag": "a", "version": 1,
                 "server": "127.0.0.1", "server_port": 9,
                 "detour": "b"},
                {"type": "masque-client", "tag": "b", "version": 1,
                 "server": "127.0.0.1", "server_port": 9,
                 "detour": "a"}]"#,
        ),
    ] {
        let json = format!(
            r#"{{"endpoints": {endpoints},
                "outbounds": [{{"type": "direct", "tag": "direct"}}],
                "route": {{"final": "direct"}}}}"#
        );
        let engine = Engine::new(option::parse(&json).unwrap());
        let result = tokio::time::timeout(Duration::from_secs(15), engine.start_endpoints())
            .await
            .unwrap_or_else(|_| panic!("{name}: endpoint start deadlocked"));
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("circular endpoint startup dependency"),
            "{name}: {err}"
        );
    }
}

/// Synthetic gateway. The first tunnel expires, the next loses TCP, the
/// third must receive a fresh CONNECT. No public VPN service is involved.
#[tokio::test]
async fn batch116_cstp_rekey_then_reconnect() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (finish_tx, finish_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let gateway = tokio::spawn(async move {
        for attempt in 0..3 {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(socket).await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(stream.read_u8().await.unwrap());
                assert!(header.len() < 8192);
            }
            assert!(header.starts_with(b"CONNECT /CSCOSSLC/tunnel "));
            let rekey = if attempt == 0 {
                "X-CSTP-Rekey-Time: 1\r\nX-CSTP-Rekey-Method: new-tunnel\r\n"
            } else {
                ""
            };
            stream.write_all(format!("HTTP/1.1 200 CONNECTED\r\nX-CSTP-Address: 10.8.0.2\r\nX-CSTP-MTU: 1400\r\n{rekey}\r\n").as_bytes()).await.unwrap();
            if attempt == 0 {
                let start = std::time::Instant::now();
                let mut data = [0; 512];
                while matches!(stream.read(&mut data).await,Ok(n) if n>0) {}
                assert!(start.elapsed() >= Duration::from_millis(900));
            }
            if attempt == 2 {
                finish_tx.send(()).unwrap();
                stop_rx.await.unwrap();
                drop(stream);
                assert!(
                    tokio::time::timeout(Duration::from_millis(1200), listener.accept())
                        .await
                        .is_err()
                );
                break;
            }
        }
    });
    let json = format!(
        r#"{{"endpoints":[{{"type":"openconnect","tag":"oc","server":"https://127.0.0.1:{port}/","cookie":"webvpn=synthetic","no_udp":true,"tls":{{"insecure":true,"server_name":"localhost"}}}}]}}"#
    );
    let client = Engine::new(option::parse(&json).unwrap());
    client.start_inbounds().await.unwrap();
    tokio::time::timeout(Duration::from_secs(7), finish_rx)
        .await
        .expect("no replacement CONNECT")
        .unwrap();
    client.close_endpoints().await;
    stop_tx.send(()).unwrap();
    gateway.await.unwrap();
}

#[test]
fn batch116_openconnect_reconnect_timeout() {
    for (timeout, ok) in [
        ("0s", true),
        ("10s", true),
        ("invalid", false),
        ("-1s", false),
    ] {
        let json = format!(
            r#"{{"endpoints":[{{"type":"openconnect","tag":"oc","server":"https://127.0.0.1:1","cookie":"webvpn=synthetic","reconnect_timeout":"{timeout}"}}]}}"#
        );
        assert_eq!(option::parse(&json).is_ok(), ok, "{timeout}");
    }
}
