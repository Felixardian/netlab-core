//! Docker-peer interop (official test/ style): in-process Rust
//! engine against official sing-box image / shadowsocks-rust.
//! Gated: #[ignore] + SINGBOX_RUST_INTEROP=1; run with
//! cargo test -p sing-box-box --test interop -- --ignored --nocapture
//! Requires Docker with --network host (CI runner). Local sandbox
//! has no Docker; first real run is the interop workflow.

use sha2::{Digest, Sha256};
use singbox::Engine;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const IMAGE_SINGBOX: &str = "ghcr.io/sagernet/sing-box:v1.15.0-beta.1";
const IMAGE_SSSERVER: &str = "ghcr.io/shadowsocks/ssserver-rust:latest";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const PASSWORD: &str = "interop-password";
// 2022-blake3-aes-128-gcm: base64 of 16 bytes.
const SS2022_PASSWORD: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";

fn gate() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_INTEROP").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_INTEROP=1 required for docker interop tests"
    );
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct DockerGuard {
    name: String,
}

impl DockerGuard {
    fn run(name: &str, args: &[String]) -> Self {
        let status = Command::new("docker")
            .args(["rm", "-f", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = status;
        let output = Command::new("docker")
            .arg("run")
            .arg("-d")
            .arg("--name")
            .arg(name)
            .arg("--network")
            .arg("host")
            .args(args)
            .output()
            .expect("docker run");
        assert!(
            output.status.success(),
            "docker run {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        DockerGuard {
            name: name.to_string(),
        }
    }
}

impl Drop for DockerGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Ok(output) = Command::new("docker").args(["logs", &self.name]).output() {
                eprintln!(
                    "docker logs {}:\n{}{}",
                    self.name,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 65536];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        }
    });
    addr
}

fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 65536];
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&buf[..n], peer);
        }
    });
    addr
}

/// Condition wait with a deadline: poll until the port accepts
/// instead of sleeping a fixed duration.
fn wait_tcp(port: u16) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "port {port} did not listen within 30s"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Same for UDP-only servers (hysteria2): a connected UDP socket
/// gets ECONNREFUSED from the ICMP port-unreachable while
/// nothing listens; a reply or a silent timeout means the
/// server socket is up (it drops the garbage probe).
fn wait_udp(port: u16) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(("127.0.0.1", port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let _ = socket.send(&[0u8; 16]);
        let mut buf = [0u8; 64];
        match socket.recv(&mut buf) {
            Ok(_) => return,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                return;
            }
            Err(_) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "udp port {port} did not listen within 30s"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn make_cert(dir: &std::path::Path) -> (String, String) {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=local.test",
            "-addext",
            "subjectAltName=DNS:local.test",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl");
    assert!(status.success());
    (
        cert.to_string_lossy().into_owned(),
        key.to_string_lossy().into_owned(),
    )
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("singbox-interop-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn socks5_tcp(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);
    let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "socks connect reply");
    stream.write_all(payload).await.unwrap();
    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut received))
        .await
        .expect("echo timeout")
        .unwrap();
    received
}

async fn socks5_udp(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00, "socks udp associate reply");
    let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0, 0, 0, 0x01, 127, 0, 0, 1];
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay).await.unwrap();
    let mut buf = vec![0u8; 65536];
    let (n, _) = tokio::time::timeout(Duration::from_secs(20), socket.recv_from(&mut buf))
        .await
        .expect("udp echo timeout")
        .unwrap();
    assert!(n > 10);
    buf[10..n].to_vec()
}

/// testSuit equivalent: TCP small + 256 KiB + UDP roundtrip.
async fn test_suite(proxy: SocketAddr, tcp_target: SocketAddr, udp_target: SocketAddr) {
    let small = b"interop-ping";
    assert_eq!(socks5_tcp(proxy, tcp_target, small).await, small);
    let mut payload = vec![0u8; 256 * 1024];
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    let received = socks5_tcp(proxy, tcp_target, &payload).await;
    assert_eq!(
        Sha256::digest(&received),
        Sha256::digest(&payload),
        "256KiB sha256"
    );
    let udp_payload = b"interop-udp";
    assert_eq!(
        socks5_udp(proxy, udp_target, udp_payload).await,
        udp_payload
    );
}

async fn rust_client(outbound_json: &str) -> SocketAddr {
    let config = format!(
        r#"{{"log":{{"level":"info"}},
            "inbounds":[{{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":[{outbound_json},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let engine: Arc<Engine> = Engine::new(option::parse(&config).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    // Leak the engine for the test duration (process exits after).
    std::mem::forget(engine);
    *addrs.values().next().expect("mixed inbound addr")
}

fn official_server(name: &str, config: &str, dir: &std::path::Path) -> DockerGuard {
    let path = dir.join("config.json");
    std::fs::write(&path, config).unwrap();
    DockerGuard::run(
        name,
        &[
            "-v".into(),
            format!("{}:/etc/sing-box", dir.display()),
            IMAGE_SINGBOX.into(),
            "run".into(),
            "-c".into(),
            "/etc/sing-box/config.json".into(),
        ],
    )
}

#[tokio::test]
#[ignore]
async fn interop_ss2022_outbound_shadowsocks_rust() {
    gate();
    let tcp = tcp_echo();
    let udp = udp_echo();
    let port = free_port();
    let _docker = DockerGuard::run(
        "interop-ssserver",
        &[
            IMAGE_SSSERVER.into(),
            "ssserver".into(),
            "-s".into(),
            format!("127.0.0.1:{port}"),
            "-m".into(),
            "2022-blake3-aes-128-gcm".into(),
            "-k".into(),
            SS2022_PASSWORD.into(),
            "-U".into(),
        ],
    );
    wait_tcp(port);
    let proxy = rust_client(&format!(
        r#"{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{port},"method":"2022-blake3-aes-128-gcm","password":"{SS2022_PASSWORD}"}}"#
    ))
    .await;
    test_suite(proxy, tcp, udp).await;
}

#[tokio::test]
#[ignore]
async fn interop_ss2022_inbound_official() {
    gate();
    let tcp = tcp_echo();
    let udp = udp_echo();
    let server_port = free_port();
    let config = format!(
        r#"{{"log":{{"level":"info"}},
            "inbounds":[{{"type":"shadowsocks","tag":"in","listen":"127.0.0.1","listen_port":{server_port},"method":"2022-blake3-aes-128-gcm","password":"{SS2022_PASSWORD}"}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#
    );
    let engine: Arc<Engine> = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    std::mem::forget(engine);
    let client_port = free_port();
    let dir = temp_dir("ss-inbound");
    let client_config = format!(
        r#"{{"log":{{"level":"info"}},
            "inbounds":[{{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":{client_port}}}],
            "outbounds":[{{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":{server_port},"method":"2022-blake3-aes-128-gcm","password":"{SS2022_PASSWORD}"}},{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"proxy"}}}}"#
    );
    let _docker = official_server("interop-official-ss-client", &client_config, &dir);
    wait_tcp(client_port);
    test_suite(SocketAddr::from(([127, 0, 0, 1], client_port)), tcp, udp).await;
}

#[tokio::test]
#[ignore]
async fn interop_vless_vision_outbound_official() {
    gate();
    let tcp = tcp_echo();
    let udp = udp_echo();
    let dir = temp_dir("vision");
    let (cert, key) = make_cert(&dir);
    let port = free_port();
    let server_config = format!(
        r#"{{"log":{{"level":"info"}},
            "inbounds":[{{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":{port},"users":[{{"name":"u","uuid":"{UUID}","flow":"xtls-rprx-vision"}}],"tls":{{"enabled":true,"certificate_path":"/etc/sing-box/cert.pem","key_path":"/etc/sing-box/key.pem"}}}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#
    );
    let _ = (cert, key);
    let _docker = official_server("interop-official-vision", &server_config, &dir);
    wait_tcp(port);
    let proxy = rust_client(&format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{port},"uuid":"{UUID}","flow":"xtls-rprx-vision","tls":{{"enabled":true,"server_name":"local.test","insecure":true}}}}"#
    ))
    .await;
    test_suite(proxy, tcp, udp).await;
}

#[tokio::test]
#[ignore]
async fn interop_hysteria2_outbound_official() {
    gate();
    let tcp = tcp_echo();
    let udp = udp_echo();
    let dir = temp_dir("hy2");
    let _ = make_cert(&dir);
    let port = free_port();
    let server_config = format!(
        r#"{{"log":{{"level":"info"}},
            "inbounds":[{{"type":"hysteria2","tag":"in","listen":"127.0.0.1","listen_port":{port},"users":[{{"name":"u","password":"{PASSWORD}"}}],"tls":{{"enabled":true,"alpn":["h3"],"certificate_path":"/etc/sing-box/cert.pem","key_path":"/etc/sing-box/key.pem"}}}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#
    );
    let _docker = official_server("interop-official-hy2", &server_config, &dir);
    wait_udp(port);
    let proxy = rust_client(&format!(
        r#"{{"type":"hysteria2","tag":"proxy","server":"127.0.0.1","server_port":{port},"password":"{PASSWORD}","tls":{{"enabled":true,"server_name":"local.test","insecure":true,"alpn":["h3"]}}}}"#
    ))
    .await;
    test_suite(proxy, tcp, udp).await;
}

const IMAGE_XRAY: &str = "teddysun/xray:latest";
const IMAGE_HYSTERIA: &str = "tobyxdd/hysteria:latest";

fn peer_server(
    name: &str,
    image: &str,
    config_name: &str,
    config: &str,
    dir: &std::path::Path,
    args: &[&str],
) -> DockerGuard {
    std::fs::write(dir.join(config_name), config).unwrap();
    let mut run_args: Vec<String> = vec![
        "-v".into(),
        format!("{}:/etc/peer", dir.display()),
        image.into(),
    ];
    run_args.extend(args.iter().map(|a| a.to_string()));
    DockerGuard::run(name, &run_args)
}

#[tokio::test]
#[ignore]
async fn interop_trojan_outbound_xray() {
    gate();
    let tcp = tcp_echo();
    let udp = udp_echo();
    let dir = temp_dir("xray-trojan");
    let _ = make_cert(&dir);
    let port = free_port();
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
            "inbounds":[{{"port":{port},"listen":"127.0.0.1","protocol":"trojan",
              "settings":{{"clients":[{{"password":"{PASSWORD}"}}]}},
              "streamSettings":{{"network":"tcp","security":"tls",
                "tlsSettings":{{"certificates":[{{"certificateFile":"/etc/peer/cert.pem","keyFile":"/etc/peer/key.pem"}}]}}}}}}],
            "outbounds":[{{"protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let _docker = peer_server(
        "interop-xray-trojan",
        IMAGE_XRAY,
        "config.json",
        &config,
        &dir,
        &["xray", "run", "-c", "/etc/peer/config.json"],
    );
    wait_tcp(port);
    let proxy = rust_client(&format!(
        r#"{{"type":"trojan","tag":"proxy","server":"127.0.0.1","server_port":{port},"password":"{PASSWORD}","tls":{{"enabled":true,"server_name":"local.test","insecure":true}}}}"#
    ))
    .await;
    test_suite(proxy, tcp, udp).await;
}

#[tokio::test]
#[ignore]
async fn interop_vless_reality_outbound_xray() {
    gate();
    let tcp = tcp_echo();
    let udp = udp_echo();
    let dir = temp_dir("xray-reality");
    let port = free_port();
    // Reality dest google.com:443 (official test topology);
    // requires outbound network in CI.
    let config = format!(
        r#"{{"log":{{"loglevel":"warning"}},
            "inbounds":[{{"port":{port},"listen":"127.0.0.1","protocol":"vless",
              "settings":{{"clients":[{{"id":"{UUID}","flow":"xtls-rprx-vision"}}],"decryption":"none"}},
              "streamSettings":{{"network":"tcp","security":"reality",
                "realitySettings":{{"show":true,"dest":"google.com:443","serverNames":["google.com"],"minClientVer":"0.0.0","maxTimeDiff":0,
                  "privateKey":"uKKhI5gnCXes64sf4iTwcGz4w-Au_i2gZgKZ3OBl0kM",
                  "shortIds":["0123456789abcdef"]}}}}}}],
            "outbounds":[{{"protocol":"freedom","settings":{{"finalRules":[{{"action":"allow"}}]}}}}]}}"#
    );
    let _docker = peer_server(
        "interop-xray-reality",
        IMAGE_XRAY,
        "config.json",
        &config,
        &dir,
        &["xray", "run", "-c", "/etc/peer/config.json"],
    );
    wait_tcp(port);
    let proxy = rust_client(&format!(
        r#"{{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":{port},"uuid":"{UUID}","flow":"xtls-rprx-vision","tls":{{"enabled":true,"server_name":"google.com","utls":{{"enabled":true,"fingerprint":"chrome"}},"reality":{{"enabled":true,"public_key":"uiDsDkIZKQSCxtHZIAr3hVPhWmmKvtUkVUM_N7ns20E","short_id":"0123456789abcdef"}}}}}}"#
    ))
    .await;
    test_suite(proxy, tcp, udp).await;
}

#[tokio::test]
#[ignore]
async fn interop_hysteria2_outbound_hysteria_official() {
    gate();
    let tcp = tcp_echo();
    let udp = udp_echo();
    let dir = temp_dir("hysteria-official");
    let _ = make_cert(&dir);
    let port = free_port();
    let config = format!(
        "listen: 127.0.0.1:{port}\n\
         tls:\n  cert: /etc/peer/cert.pem\n  key: /etc/peer/key.pem\n\
         auth:\n  type: password\n  password: {PASSWORD}\n"
    );
    let _docker = peer_server(
        "interop-hysteria-official",
        IMAGE_HYSTERIA,
        "config.yaml",
        &config,
        &dir,
        &["server", "-c", "/etc/peer/config.yaml"],
    );
    wait_udp(port);
    let proxy = rust_client(&format!(
        r#"{{"type":"hysteria2","tag":"proxy","server":"127.0.0.1","server_port":{port},"password":"{PASSWORD}","tls":{{"enabled":true,"server_name":"local.test","insecure":true,"alpn":["h3"]}}}}"#
    ))
    .await;
    test_suite(proxy, tcp, udp).await;
}
