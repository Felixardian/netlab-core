use singbox::Engine;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

/// Upstream SOCKS5 server: a second engine with mixed inbound -> direct.
async fn upstream_socks() -> SocketAddr {
    let options = option::parse(
        r#"{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    *addrs.values().next().unwrap()
}

async fn socks5_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target.ip() {
        std::net::IpAddr::V4(ip) => req.extend_from_slice(&ip.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "socks connect failed: {head:?}");
    stream.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await.unwrap();
    got
}

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "singbox-rust-provider-{}-{name}",
        std::process::id()
    ))
}

#[tokio::test]
async fn local_provider_injects_and_refreshes() {
    let echo = echo_server().await;
    let upstream = upstream_socks().await;
    let path = temp_path("local.json");
    let subscription = |tag: &str, port: u16| {
        format!(
            r#"{{"outbounds":[
                {{"type":"direct","tag":"dropped"}},
                {{"type":"socks","tag":"{tag}","server":"127.0.0.1","server_port":{port}}},
                {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":9}}
            ]}}"#
        )
    };
    std::fs::write(&path, subscription("node", upstream.port())).unwrap();
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"sel","providers":["p"],"default":"p/node"}},
            {{"type":"selector","tag":"filtered","providers":["p"],"exclude":"dead$"}},
            {{"type":"loadbalance","tag":"lb","use_all_providers":true}}
          ],
          "providers": [{{"type":"local","tag":"p","path":{}}}],
          "route": {{"final":"sel"}}
        }}"#,
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();

    // direct/block/group entries dropped, nodes prefixed provider/tag.
    assert_eq!(engine.provider_nodes("p"), ["p/node", "p/dead"]);
    assert_eq!(engine.group_members("sel"), ["p/node", "p/dead"]);
    assert_eq!(engine.group_members("filtered"), ["p/node"]);
    assert_eq!(engine.group_members("lb"), ["p/node", "p/dead"]);
    assert!(engine.provider_updated_at("p").is_some());
    assert_eq!(socks5_echo(proxy, echo, b"local").await, b"local");

    // Refresh after file change: node renamed, default falls to first.
    std::fs::write(&path, subscription("node2", upstream.port())).unwrap();
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node2", "p/dead"]);
    assert_eq!(socks5_echo(proxy, echo, b"local2").await, b"local2");

    // Explicit selection of a provider node, then a broken update
    // keeps the old nodes (and the selection).
    engine.select("sel", "p/node2").unwrap();
    std::fs::write(&path, "not a subscription").unwrap();
    assert!(engine.refresh_provider("p").await.is_err());
    assert_eq!(engine.provider_nodes("p"), ["p/node2", "p/dead"]);
    assert_eq!(socks5_echo(proxy, echo, b"kept").await, b"kept");
    let _ = std::fs::remove_file(&path);
}

#[derive(Default)]
struct RemoteState {
    body: String,
    etag: String,
    status: u16,
    seen_user_agent: String,
    seen_if_none_match: String,
}

async fn remote_server(state: Arc<Mutex<RemoteState>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let state = state.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                if state.lock().unwrap().status == 0 {
                    // Hung subscription endpoint: accept, never reply.
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    return;
                }
                let (status, etag, body) = {
                    let mut state = state.lock().unwrap();
                    for line in head.lines() {
                        if let Some((name, value)) = line.split_once(':') {
                            match name.trim().to_ascii_lowercase().as_str() {
                                "user-agent" => state.seen_user_agent = value.trim().to_string(),
                                "if-none-match" => {
                                    state.seen_if_none_match = value.trim().to_string()
                                }
                                _ => {}
                            }
                        }
                    }
                    if !state.seen_if_none_match.is_empty()
                        && state.seen_if_none_match == state.etag
                        && state.status == 200
                    {
                        (304, state.etag.clone(), String::new())
                    } else {
                        (state.status, state.etag.clone(), state.body.clone())
                    }
                };
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nEtag: {etag}\r\nsubscription-userinfo: upload=10; download=20; total=100; expire=1893456000;\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn remote_provider_fetch_refresh_and_failure_retention() {
    let echo = echo_server().await;
    let upstream = upstream_socks().await;
    let subscription = |tag: &str| {
        format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"{tag}","server":"127.0.0.1","server_port":{}}}]}}"#,
            upstream.port()
        )
    };
    let state = Arc::new(Mutex::new(RemoteState {
        body: subscription("node"),
        etag: "v1".into(),
        status: 200,
        ..Default::default()
    }));
    let server = remote_server(state.clone()).await;
    let cache_path = temp_path("remote-cache.txt");
    let _ = std::fs::remove_file(&cache_path);
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"urltest","tag":"auto","providers":["p"],"interval":"3m"}}
          ],
          "providers": [{{"type":"remote","tag":"p",
                          "url":"http://{server}/sub",
                          "path":{},
                          "user_agent":"test-agent/1.0",
                          "update_interval":"-1s",
                          "download_detour":"direct",
                          "health_check":{{"enabled":false,"url":"http://{server}/generate_204","timeout":"3s"}}}}],
          "route": {{"final":"auto"}}
        }}"#,
        serde_json::to_string(&cache_path.to_string_lossy()).unwrap()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();

    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    assert_eq!(engine.group_members("auto"), ["p/node"]);
    assert_eq!(socks5_echo(proxy, echo, b"remote").await, b"remote");
    let info = engine.provider_subscription_info("p").unwrap();
    assert_eq!((info.upload, info.download, info.total), (10, 20, 100));
    assert_eq!(state.lock().unwrap().seen_user_agent, "test-agent/1.0");
    assert!(cache_path.exists());

    // Health check probes through the provider node.
    let health = engine.provider_health_check("p").await.unwrap();
    assert!(health.contains_key("p/node"), "{health:?}");

    // Refresh picks up the renamed node.
    {
        let mut state = state.lock().unwrap();
        state.body = subscription("node2");
        state.etag = "v2".into();
    }
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node2"]);
    assert_eq!(socks5_echo(proxy, echo, b"remote2").await, b"remote2");

    // ETag revalidation: 304 keeps nodes and succeeds.
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(state.lock().unwrap().seen_if_none_match, "v2");
    assert_eq!(engine.provider_nodes("p"), ["p/node2"]);

    // HTTP failure keeps old nodes.
    state.lock().unwrap().status = 500;
    state.lock().unwrap().etag = "v3".into();
    assert!(engine.refresh_provider("p").await.is_err());
    assert_eq!(engine.provider_nodes("p"), ["p/node2"]);
    assert_eq!(socks5_echo(proxy, echo, b"kept").await, b"kept");
    let _ = std::fs::remove_file(&cache_path);
}

#[tokio::test]
async fn inline_provider_and_compatible_fallback() {
    let echo = echo_server().await;
    let upstream = upstream_socks().await;
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"selector","tag":"sel","providers":["seed"],"default":"seed/node"}},
            {{"type":"selector","tag":"empty","providers":["none"],"default":"Compatible"}}
          ],
          "providers": [
            {{"type":"inline","tag":"seed","outbounds":[
              {{"type":"socks","tag":"node","server":"127.0.0.1","server_port":{}}},
              {{"type":"socks","server":"127.0.0.1","server_port":{}}}
            ]}},
            {{"type":"inline","tag":"none","outbounds":[]}}
          ],
          "route": {{"final":"sel"}}
        }}"#,
        upstream.port(),
        upstream.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    // Inline nodes exist before start; empty tag becomes seed/<index>.
    assert_eq!(engine.provider_nodes("seed"), ["seed/node", "seed/1"]);
    assert_eq!(engine.group_members("empty"), ["Compatible"]);
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    assert_eq!(socks5_echo(proxy, echo, b"inline").await, b"inline");
    assert!(engine.refresh_provider("seed").await.is_err());
}

/// Upstream Shadowsocks server: second engine, ss inbound -> direct.
async fn upstream_shadowsocks() -> SocketAddr {
    let options = option::parse(
        r#"{"inbounds":[{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1",
              "listen_port":0,"network":["tcp"],"method":"aes-256-gcm",
              "password":"clash-secret"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    *addrs.values().next().unwrap()
}

#[tokio::test]
async fn clash_yaml_provider_real_chain_and_skips() {
    let echo = echo_server().await;
    let ss = upstream_shadowsocks().await;
    let socks = upstream_socks().await;
    let clash = format!(
        "proxies:\n  - name: ss-node\n    type: ss\n    server: 127.0.0.1\n    port: {}\n    cipher: aes-256-gcm\n    password: clash-secret\n    udp: true\n  - name: socks-node\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n    udp: true\n  - name: mystery\n    type: ssr\n    server: 127.0.0.1\n    port: 8388\n  - name: wg-node\n    type: wireguard\n    server: 127.0.0.1\n    port: 51820\n    ip: 10.0.0.2\n    private-key: AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n    public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\n    allowed-ips: ['0.0.0.0/0']\n  - name: ts-node\n    type: tailscale\n    hostname: ts\n",
        ss.port(),
        socks.port()
    );
    // Unknown types and tailscale are skipped with counted notes
    // (SBR skips unknown silently); wireguard returns as a
    // provider endpoint.
    let parsed = option::parse_subscription_nodes(&clash).unwrap();
    assert_eq!(parsed.outbounds.len(), 2);
    assert_eq!(parsed.endpoints.len(), 1);
    assert_eq!(parsed.endpoints[0].tag, "wg-node");
    assert!(
        parsed
            .notes
            .iter()
            .any(|n| n.contains("skipped 1 unknown-type")),
        "{:?}",
        parsed.notes
    );
    assert!(
        parsed
            .notes
            .iter()
            .any(|n| n.contains("skipped 1 tailscale")),
        "{:?}",
        parsed.notes
    );

    let path = temp_path("clash.yaml");
    std::fs::write(&path, &clash).unwrap();
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"sel","providers":["p"],"default":"p/ss-node"}}
          ],
          "providers": [{{"type":"local","tag":"p","path":{}}}],
          "route": {{"final":"sel"}}
        }}"#,
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    assert_eq!(
        engine.provider_nodes("p"),
        ["p/ss-node", "p/socks-node", "p/wg-node"]
    );
    assert_eq!(socks5_echo(proxy, echo, b"clash-ss").await, b"clash-ss");
    engine.select("sel", "p/socks-node").unwrap();
    assert_eq!(
        socks5_echo(proxy, echo, b"clash-socks").await,
        b"clash-socks"
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn sip008_provider_real_chain() {
    let echo = echo_server().await;
    let ss = upstream_shadowsocks().await;
    let sip008 = format!(
        r#"{{"version":1,"servers":[{{"id":"x","remarks":"sip-node",
            "server":"127.0.0.1","server_port":{},
            "password":"clash-secret","method":"aes-256-gcm"}}]}}"#,
        ss.port()
    );
    let path = temp_path("sip008.json");
    std::fs::write(&path, &sip008).unwrap();
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"sel","providers":["p"],"default":"p/sip-node"}}
          ],
          "providers": [{{"type":"local","tag":"p","path":{}}}],
          "route": {{"final":"sel"}}
        }}"#,
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/sip-node"]);
    assert_eq!(socks5_echo(proxy, echo, b"sip008").await, b"sip008");
    let _ = std::fs::remove_file(&path);

    // A plugin server parses (SIP003 plugin implemented).
    let nodes = option::parse_subscription(
        r#"{"version":1,"servers":[{"remarks":"p","server":"127.0.0.1",
            "server_port":8388,"password":"x","method":"aes-256-gcm",
            "plugin":"obfs-local","plugin_opts":"obfs=http"}]}"#,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
}

#[test]
fn clash_type_mappings() {
    use option::OutboundKind;
    let clash = r#"
proxies:
  - name: vm
    type: vmess
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    network: ws
    ws-opts:
      path: /ws
      headers: {Host: vm.example.com}
  - name: vl
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    tls: true
    servername: vl.example.com
    client-fingerprint: chrome
    reality-opts: {public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", short-id: abcd}
  - name: tr
    type: trojan
    server: example.com
    port: 443
    password: pw
    skip-cert-verify: true
    network: grpc
    grpc-opts: {grpc-service-name: trojan-grpc}
  - name: hy2
    type: hysteria2
    server: example.com
    port: 443
    password: pw
    up: "100 Mbps"
    down: 50
    obfs: salamander
    obfs-password: obfs-pw
  - name: tu
    type: tuic
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    password: pw
    congestion-controller: bbr
    heartbeat-interval: 10
  - name: at
    type: anytls
    server: example.com
    port: 443
    password: pw
    idle-session-check-interval: 30
    min-idle-session: 2
    client-metadata: test-client/1.0
  - name: hp
    type: http
    server: example.com
    port: 8080
    username: user
    password: pw
  - name: sh
    type: ssh
    server: example.com
    port: 22
    username: root
    password: pw
  - name: sn
    type: snell
    server: example.com
    port: 443
    psk: pw
    version: 4
    obfs-opts: {mode: http, host: example.com}
  - name: hy
    type: hysteria
    server: example.com
    port: 443
    up: 100
    down: 200
    auth-str: hy-auth
"#;
    let (nodes, notes) = option::parse_subscription_detailed(clash).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(nodes.len(), 10);
    let by_tag = |tag: &str| nodes.iter().find(|n| n.tag == tag).unwrap();
    match &by_tag("vm").kind {
        OutboundKind::Vmess {
            security,
            tls,
            transport,
            ..
        } => {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            assert_eq!(security, "aes-128-gcm");
            assert_eq!(
                tls.as_ref().unwrap().server_name.as_deref(),
                Some("vm.example.com")
            );
            assert!(matches!(
                transport,
                Some(option::Transport::WebSocket { .. })
            ));
        }
        other => panic!("vm: {other:?}"),
    }
    match &by_tag("vl").kind {
        OutboundKind::Vless {
            flow,
            packet_encoding,
            tls,
            ..
        } => {
            assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
            assert_eq!(packet_encoding.as_deref(), Some("xudp"));
            let tls = tls.as_ref().unwrap();
            assert_eq!(tls.utls.as_ref().unwrap().fingerprint, "chrome");
            let reality = tls.reality.as_ref().unwrap();
            assert!(reality.enabled);
            assert_eq!(reality.short_id, "abcd");
        }
        other => panic!("vl: {other:?}"),
    }
    match &by_tag("tr").kind {
        OutboundKind::Trojan { tls, transport, .. } => {
            assert!(tls.as_ref().unwrap().insecure);
            assert!(matches!(transport, Some(option::Transport::Grpc { .. })));
        }
        other => panic!("tr: {other:?}"),
    }
    match &by_tag("hy2").kind {
        OutboundKind::Hysteria2 {
            up_mbps,
            down_mbps,
            obfs_password,
            ..
        } => {
            // clashSpeedToIntMbps truncation, same as SBR:
            // "100 Mbps" = 12.5MB/s -> 12 * 8 = 96.
            assert_eq!(*up_mbps, 96);
            assert_eq!(*down_mbps, 50);
            assert_eq!(obfs_password.as_deref(), Some("obfs-pw"));
        }
        other => panic!("hy2: {other:?}"),
    }
    match &by_tag("tu").kind {
        OutboundKind::Tuic {
            congestion_control,
            heartbeat,
            ..
        } => {
            assert_eq!(congestion_control, "bbr");
            assert_eq!(heartbeat.as_deref(), Some("10s"));
        }
        other => panic!("tu: {other:?}"),
    }
    match &by_tag("at").kind {
        OutboundKind::AnyTls {
            idle_session_check_interval,
            min_idle_session,
            client_metadata,
            ..
        } => {
            assert_eq!(idle_session_check_interval.as_deref(), Some("30s"));
            assert_eq!(*min_idle_session, 2);
            assert_eq!(client_metadata, "test-client/1.0");
        }
        other => panic!("at: {other:?}"),
    }
    assert!(matches!(by_tag("hp").kind, OutboundKind::Http { .. }));
    match &by_tag("sh").kind {
        OutboundKind::Ssh { user, .. } => assert_eq!(user, "root"),
        other => panic!("sh: {other:?}"),
    }
    match &by_tag("sn").kind {
        OutboundKind::Snell {
            version, obfs_mode, ..
        } => {
            assert_eq!(*version, 4);
            assert_eq!(obfs_mode, "http");
        }
        other => panic!("sn: {other:?}"),
    }
    match &by_tag("hy").kind {
        OutboundKind::Hysteria {
            send_bps,
            receive_bps,
            auth,
            ..
        } => {
            assert_eq!(*send_bps, 100 * 125_000);
            assert_eq!(*receive_bps, 200 * 125_000);
            assert_eq!(auth, "hy-auth");
        }
        other => panic!("hy: {other:?}"),
    }
    // Unknown type alone: explicit counted error.
    let err = option::parse_subscription(
        "proxies:\n  - name: x\n    type: ssr\n    server: example.com\n    port: 443\n",
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("skipped 1 unknown-type"), "{err}");
}

#[test]
fn override_tls_utls_reality_ech_merge() {
    use option::OutboundKind;
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "providers":[{"type":"remote","tag":"p","url":"https://example.com/sub",
              "override_tls":{
                "utls":{"enabled":true,"fingerprint":"firefox"},
                "reality":{"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"abcd"},
                "ech":{"enabled":true,"config":["-----BEGIN ECH CONFIGS-----","AAAA","-----END ECH CONFIGS-----"]}
              }}]}"#,
    )
    .unwrap();
    let overrides = match &options.providers[0].kind {
        option::ProviderKind::Remote { overrides, .. } => overrides.clone(),
        other => panic!("{other:?}"),
    };
    // Node with an existing tls block: sub-blocks merge field-wise,
    // untouched fields keep node values.
    let mut nodes = option::parse_subscription(
        r#"{"outbounds":[{"type":"vless","tag":"vl","server":"example.com",
            "server_port":443,"uuid":"11111111-2222-3333-4444-555555555555",
            "tls":{"enabled":true,"server_name":"orig.example.com",
                   "utls":{"enabled":true,"fingerprint":"chrome"}}}]}"#,
    )
    .unwrap();
    option::apply_provider_overrides(&mut nodes[0], "p", &[], &overrides);
    match &nodes[0].kind {
        OutboundKind::Vless { tls, .. } => {
            let tls = tls.as_ref().unwrap();
            assert_eq!(tls.server_name.as_deref(), Some("orig.example.com"));
            assert_eq!(tls.utls.as_ref().unwrap().fingerprint, "firefox");
            let reality = tls.reality.as_ref().unwrap();
            assert!(reality.enabled);
            assert_eq!(reality.short_id, "abcd");
            let ech = tls.ech.as_ref().unwrap();
            assert!(ech.enabled);
            assert_eq!(ech.config.len(), 3);
        }
        other => panic!("{other:?}"),
    }
    // Node without a tls block stays without one (overrideTLSOption
    // nil behavior).
    let mut nodes = option::parse_subscription(
        r#"{"outbounds":[{"type":"vless","tag":"vl","server":"example.com",
            "server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}]}"#,
    )
    .unwrap();
    option::apply_provider_overrides(&mut nodes[0], "p", &[], &overrides);
    match &nodes[0].kind {
        OutboundKind::Vless { tls, .. } => assert!(tls.is_none()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn remote_provider_http_client_default_reference_and_inline() {
    // http_client_provider_test.go: route default client headers
    // win over provider user_agent; tag reference and inline
    // client (with domain_resolver) are honored for downloads.
    let upstream = upstream_socks().await;
    let body = format!(
        r#"{{"outbounds":[{{"type":"socks","tag":"node","server":"127.0.0.1","server_port":{}}}]}}"#,
        upstream.port()
    );
    let state = Arc::new(Mutex::new(RemoteState {
        body,
        etag: "v1".into(),
        status: 200,
        ..Default::default()
    }));
    let server = remote_server(state.clone()).await;

    // Default mode: no provider http_client, route default wins.
    let json = format!(
        r#"{{
          "dns": {{"servers":[{{"type":"hosts","tag":"hosts","predefined":{{"sub.test":["127.0.0.1"]}}}}],"final":"hosts"}},
          "http_clients":[
            {{"tag":"first","headers":{{"User-Agent":"wrong-agent"}}}},
            {{"tag":"chosen","headers":{{"User-Agent":"client-agent"}}}}
          ],
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://sub.test:{}/sub",
                         "user_agent":"provider-agent","update_interval":"-1s"}}],
          "route":{{"default_http_client":"chosen","default_domain_resolver":"hosts","final":"direct"}}
        }}"#,
        server.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    assert_eq!(state.lock().unwrap().seen_user_agent, "client-agent");

    // Reference mode.
    state.lock().unwrap().seen_user_agent.clear();
    let json = format!(
        r#"{{
          "http_clients":[{{"tag":"chosen","headers":{{"User-Agent":"client-agent"}}}}],
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://{server}/sub",
                         "http_client":"chosen","update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    assert_eq!(state.lock().unwrap().seen_user_agent, "client-agent");

    // Inline mode with domain_resolver for the URL host.
    state.lock().unwrap().seen_user_agent.clear();
    let json = format!(
        r#"{{
          "dns": {{"servers":[{{"type":"hosts","tag":"hosts","predefined":{{"sub.test":["127.0.0.1"]}}}}],"final":"hosts"}},
          "outbounds":[{{"type":"direct","tag":"direct"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://sub.test:{}/sub",
                         "http_client":{{"domain_resolver":"hosts","headers":{{"User-Agent":"client-agent"}}}},
                         "update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#,
        server.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    assert_eq!(state.lock().unwrap().seen_user_agent, "client-agent");

    // Inline detour actually used: detour to block fails download.
    // (Detour to an empty direct outbound errors upstream; see
    // http_client.rs tests.)
    let json = format!(
        r#"{{
          "outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"block","tag":"block"}}],
          "providers":[{{"type":"remote","tag":"p","url":"http://{server}/sub",
                         "http_client":{{"detour":"block"}},"update_interval":"-1s"}}],
          "route":{{"final":"direct"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    assert!(engine.start_inbounds().await.is_err() || engine.provider_nodes("p").is_empty());
}

#[tokio::test]
async fn provider_endpoints_inline_box_and_clash_masque() {
    // Inline provider endpoints (ProviderInlineOptions.Endpoints)
    // join the group like outbound nodes.
    let json = r#"{
      "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
      "outbounds": [
        {"type":"direct","tag":"direct"},
        {"type":"selector","tag":"sel","providers":["p"],"default":"p/wg"}
      ],
      "providers": [{
        "type": "inline", "tag": "p",
        "outbounds": [{"type":"direct","tag":"d"}],
        "endpoints": [{
          "type": "wireguard", "tag": "wg",
          "address": ["10.0.0.2/32"],
          "private_key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
          "peers": [{"address": "127.0.0.1", "port": 51820,
                     "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                     "allowed_ips": ["0.0.0.0/0"]}]
        }]
      }],
      "route": {"final": "sel"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/d", "p/wg"]);
    assert!(engine.group_members("sel").contains(&"p/wg".to_string()));
    engine.select("sel", "p/wg").unwrap();

    // sing-box subscription endpoints[] (sing_box.go).
    let parsed = option::parse_subscription_nodes(
        r#"{"outbounds":[{"type":"direct","tag":"x"}],
            "endpoints":[{"type":"wireguard","tag":"wg2",
              "address":["10.0.0.3/32"],
              "private_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
              "peers":[{"address":"127.0.0.1","port":51820,
                        "public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                        "allowed_ips":["0.0.0.0/0"]}]}]}"#,
    )
    .unwrap();
    assert_eq!(parsed.outbounds.len(), 0); // direct dropped
    assert_eq!(parsed.endpoints.len(), 1);
    assert_eq!(parsed.endpoints[0].tag, "wg2");

    // Clash masque proxy -> masque-client endpoint (warp).
    let clash = "\
proxies:
  - name: warp-node
    type: masque
    server: 162.159.198.1
    port: 443
    private-key: LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0t
    public-key: LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0=
    ip: 172.16.0.2
    ipv6: 2606:4700:110::2
    sni: consumer-masque.cloudflareclient.com
    network: h3
    congestion-controller: bbr
";
    let parsed = option::parse_subscription_nodes(clash).unwrap();
    assert_eq!(parsed.endpoints.len(), 1, "{:?}", parsed.notes);
    assert_eq!(parsed.endpoints[0].type_name(), "masque-client");

    // override_endpoint.on_demand is applied to provider
    // endpoints (parser.go overrideEndpoints).
    let path = temp_path("override-endpoint.yaml");
    std::fs::write(
        &path,
        "\
proxies:
  - name: wg-node
    type: wireguard
    server: 127.0.0.1
    port: 51820
    ip: 10.0.0.2
    private-key: AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
    public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    allowed-ips: ['0.0.0.0/0']
",
    )
    .unwrap();
    let json = format!(
        r#"{{
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "providers": [{{"type":"local","tag":"p","path":{},
                         "override_endpoint":{{"on_demand":true}}}}]
        }}"#,
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    // on_demand endpoint controller (s5-misc) accepts the
    // override; pre_start succeeds with the endpoint registered.
    engine.pre_start().await.unwrap();
    assert!(engine.endpoint_options("p/wg-node").is_some());
    let _ = std::fs::remove_file(&path);
}

/// remote.go loadCacheFile: when the subscription URL changes,
/// neither the cache_file record nor the path cache file may be
/// loaded — the provider refetches and the old subscription's
/// nodes must not survive the restart.
#[tokio::test]
async fn remote_provider_url_change_refetches_instead_of_old_cache() {
    let upstream = upstream_socks().await;
    let subscription = |tag: &str| {
        format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"{tag}","server":"127.0.0.1","server_port":{}}}]}}"#,
            upstream.port()
        )
    };
    let state = Arc::new(Mutex::new(RemoteState {
        body: subscription("old-node"),
        etag: "v1".into(),
        status: 200,
        ..Default::default()
    }));
    let server = remote_server(state.clone()).await;
    let cache_path = temp_path("url-change-cache.txt");
    let db_path = temp_path("url-change-cache.db");
    let _ = std::fs::remove_file(&cache_path);
    let _ = std::fs::remove_file(&db_path);
    let config = |url_path: &str| {
        format!(
            r#"{{
              "dns": {{"servers":[{{"type":"local","tag":"local"}}],"final":"local"}},
              "outbounds": [{{"type":"direct","tag":"direct"}}],
              "providers": [{{"type":"remote","tag":"p",
                              "url":"http://{server}{url_path}",
                              "path":{},
                              "update_interval":"-1s",
                              "health_check":{{"enabled":false}},
                              "download_detour":"direct"}}],
              "route": {{"final":"direct"}},
              "experimental": {{"cache_file": {{"enabled":true,"path":{}}}}}
            }}"#,
            serde_json::to_string(&cache_path.to_string_lossy()).unwrap(),
            serde_json::to_string(&db_path.to_string_lossy()).unwrap()
        )
    };
    let engine = Engine::new(option::parse(&config("/sub-a")).unwrap());
    engine.start_services().await.unwrap();
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/old-node"]);
    drop(engine);

    // Same cache files, new URL + new subscription content: the
    // old cache must be ignored and the new nodes fetched.
    {
        let mut state = state.lock().unwrap();
        state.body = subscription("new-node");
        state.etag = "v2".into();
        state.seen_if_none_match.clear();
    }
    let engine = Engine::new(option::parse(&config("/sub-b")).unwrap());
    engine.start_services().await.unwrap();
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/new-node"]);
    // Deleted + re-added same tag, new URL: manual update must
    // work (no stale updating mark / etag from the old link).
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/new-node"]);
    let _ = std::fs::remove_file(&cache_path);
    let _ = std::fs::remove_file(&db_path);
}

/// A hung subscription endpoint must not hold the updating mark
/// forever: the fetch times out, the mark clears, and the next
/// manual update succeeds (prism.10 "provider is updating").
#[tokio::test]
async fn remote_provider_hung_fetch_times_out_and_releases_updating() {
    let upstream = upstream_socks().await;
    let subscription = format!(
        r#"{{"outbounds":[{{"type":"socks","tag":"node","server":"127.0.0.1","server_port":{}}}]}}"#,
        upstream.port()
    );
    let state = Arc::new(Mutex::new(RemoteState {
        body: subscription,
        etag: "v1".into(),
        status: 200,
        ..Default::default()
    }));
    let server = remote_server(state.clone()).await;
    let json = format!(
        r#"{{
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "providers": [{{"type":"remote","tag":"p",
                          "url":"http://{server}/sub",
                          "update_interval":"-1s",
                          "health_check":{{"enabled":false}},
                          "download_detour":"direct"}}],
          "route": {{"final":"direct"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);

    std::env::set_var("SING_BOX_PROVIDER_UPDATE_TIMEOUT_MS", "300");
    state.lock().unwrap().status = 0; // hang
    let err = engine.refresh_provider("p").await.unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    // Mark released: next update goes through, not "is updating".
    state.lock().unwrap().status = 200;
    state.lock().unwrap().etag = "v2".into();
    engine.refresh_provider("p").await.unwrap();
    std::env::remove_var("SING_BOX_PROVIDER_UPDATE_TIMEOUT_MS");
}

/// Provider module-note deviation from reF1nd remote.go
/// StartContext: initial fetch failure is non-fatal. With no
/// cache and a stalled endpoint, startup succeeds with empty
/// nodes once the first attempt settles (background retry
/// takes over); with cache, cached nodes serve.
#[tokio::test]
async fn remote_provider_initial_stall_nonfatal_without_cache() {
    let upstream = upstream_socks().await;
    let subscription = format!(
        r#"{{"outbounds":[{{"type":"socks","tag":"node","server":"127.0.0.1","server_port":{}}}]}}"#,
        upstream.port()
    );
    let state = Arc::new(Mutex::new(RemoteState {
        body: subscription,
        etag: "v1".into(),
        status: 0, // hang from the start: no cache yet
        ..Default::default()
    }));
    let server = remote_server(state.clone()).await;
    let cache_path = temp_path("initial-stall-cache.txt");
    let _ = std::fs::remove_file(&cache_path);
    let json = format!(
        r#"{{
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "providers": [{{"type":"remote","tag":"p",
                          "url":"http://{server}/sub",
                          "path":{},
                          "update_interval":"-1s",
                          "health_check":{{"enabled":false}},
                          "download_detour":"direct"}}],
          "route": {{"final":"direct"}}
        }}"#,
        serde_json::to_string(&cache_path.to_string_lossy()).unwrap()
    );
    std::env::set_var("SING_BOX_PROVIDER_UPDATE_TIMEOUT_MS", "300");
    // No cache + stalled endpoint: startup succeeds with
    // empty nodes after the first attempt times out, not
    // after the 60s fetch bound and not fatally.
    let engine = Engine::new(option::parse(&json).unwrap());
    let started = std::time::Instant::now();
    engine.start_providers().await.unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "startup waited {:?} behind a dead subscription",
        started.elapsed()
    );
    assert!(engine.provider_nodes("p").is_empty());
    // Endpoint recovers: manual refresh loads nodes while
    // the background retry is still in its backoff sleep.
    state.lock().unwrap().status = 200;
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    drop(engine);
    // Endpoint recovers: fresh start fetches + writes cache.
    state.lock().unwrap().status = 200;
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    drop(engine);

    // With cache + stalled endpoint again: cached nodes serve,
    // startup still succeeds.
    state.lock().unwrap().status = 0;
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    std::env::remove_var("SING_BOX_PROVIDER_UPDATE_TIMEOUT_MS");
    let _ = std::fs::remove_file(&cache_path);
}

#[test]
fn override_tls_fieldwise_all_fields() {
    use option::OutboundKind;
    // Every override_tls field applies field-wise
    // (overrideTLSOption), incl. pinning/ALPN/certs/fragment
    // and cross-field clearing; fragment="disorder" is a
    // beta.4 method. kernel_tx applies to the node (kTLS).
    let pin = "ab".repeat(32);
    let config = format!(
        r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
            "providers":[{{"type":"remote","tag":"p","url":"https://example.com/sub",
              "override_tls":{{
                "certificate_server_name":"cert.example.com",
                "alpn":["h2","http/1.1"],
                "min_version":"1.2","max_version":"1.3",
                "cipher_suites":["TLS_AES_128_GCM_SHA256"],
                "curve_preferences":["X25519","P256"],
                "certificate":["-----BEGIN CERTIFICATE-----","AAAA","-----END CERTIFICATE-----"],
                "certificate_pin_sha256":"{pin}",
                "client_certificate_path":"/tmp/client.pem",
                "client_key_path":"/tmp/client.key",
                "fragment":true,"fragment_fallback_delay":"500ms",
                "ech":{{"pq_signature_schemes_enabled":true}}
              }}}}]}}"#
    );
    let options = option::parse(&config).unwrap();
    let overrides = match &options.providers[0].kind {
        option::ProviderKind::Remote { overrides, .. } => overrides.clone(),
        other => panic!("{other:?}"),
    };
    let mut nodes = option::parse_subscription(
        r#"{"outbounds":[{"type":"trojan","tag":"tj","server":"example.com",
            "server_port":443,"password":"secret",
            "tls":{"enabled":true,"server_name":"orig.example.com",
                   "certificate_path":"/tmp/old-ca.pem",
                   "client_certificate":["old"],"client_key":["old"]}}]}"#,
    )
    .unwrap();
    option::apply_provider_overrides(&mut nodes[0], "p", &[], &overrides);
    match &nodes[0].kind {
        OutboundKind::Trojan { tls, .. } => {
            let tls = tls.as_ref().unwrap();
            assert_eq!(tls.server_name.as_deref(), Some("orig.example.com"));
            assert_eq!(tls.certificate_server_name, "cert.example.com");
            assert_eq!(tls.alpn, ["h2", "http/1.1"]);
            assert_eq!(tls.min_version, "1.2");
            assert_eq!(tls.max_version, "1.3");
            assert_eq!(tls.cipher_suites, ["TLS_AES_128_GCM_SHA256"]);
            assert_eq!(tls.curve_preferences, ["X25519", "P256"]);
            assert_eq!(tls.certificate.len(), 3);
            // certificate override clears certificate_path.
            assert_eq!(tls.certificate_path, "");
            assert_eq!(tls.certificate_pin_sha256, pin);
            assert!(tls.certificate_sha256.is_empty());
            assert_eq!(tls.client_certificate_path, "/tmp/client.pem");
            assert!(tls.client_certificate.is_empty());
            assert_eq!(tls.client_key_path, "/tmp/client.key");
            assert!(tls.client_key.is_empty());
            assert!(tls.fragment);
            assert!(!tls.record_fragment);
            assert_eq!(tls.fragment_fallback_delay, "500ms");
            assert!(tls.ech.as_ref().unwrap().pq_signature_schemes_enabled);
        }
        other => panic!("{other:?}"),
    }

    // enabled=true creates a TLS block on a node without one;
    // utls enabled=false clears the sub-block.
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "providers":[{"type":"remote","tag":"p","url":"https://example.com/sub",
              "override_tls":{"enabled":true,"server_name":"sni.example.com",
                              "utls":{"enabled":false}}}]}"#,
    )
    .unwrap();
    let overrides = match &options.providers[0].kind {
        option::ProviderKind::Remote { overrides, .. } => overrides.clone(),
        other => panic!("{other:?}"),
    };
    let mut nodes = option::parse_subscription(
        r#"{"outbounds":[{"type":"vless","tag":"vl","server":"example.com",
            "server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}]}"#,
    )
    .unwrap();
    option::apply_provider_overrides(&mut nodes[0], "p", &[], &overrides);
    match &nodes[0].kind {
        OutboundKind::Vless { tls, .. } => {
            let tls = tls.as_ref().unwrap();
            assert!(tls.enabled);
            assert_eq!(tls.server_name.as_deref(), Some("sni.example.com"));
            assert!(!tls.utls.as_ref().unwrap().enabled);
        }
        other => panic!("{other:?}"),
    }

    // beta.4: kernel_tx + fragment="disorder" both parse
    // and apply field-wise.
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "providers":[{"type":"remote","tag":"p","url":"https://example.com/sub",
              "override_tls":{"kernel_tx":true,"fragment":"disorder"}}]}"#,
    )
    .unwrap();
    let overrides = match &options.providers[0].kind {
        option::ProviderKind::Remote { overrides, .. } => overrides.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(overrides.tls_kernel_tx, Some(true));
    assert!(overrides.tls_fragment.is_some(), "{overrides:?}");
}

#[test]
fn override_tls_fragment_merge_semantics() {
    use option::OutboundKind;
    // option/provider.go OverrideTLSOptions unmarshal +
    // tls.go mergeRecordFragment: a present fragment pointer
    // replaces the node's method wholesale (disabled clears
    // both flags), record_fragment=false alone still clears,
    // fragment+record_fragment=true is mutually exclusive.
    // OverrideECHOptions has no query_server_name upstream.
    let apply = |override_tls: &str| {
        let config = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
                "providers":[{{"type":"remote","tag":"p","url":"https://example.com/sub",
                  "override_tls":{override_tls}}}]}}"#
        );
        let options = option::parse(&config).unwrap();
        let overrides = match &options.providers[0].kind {
            option::ProviderKind::Remote { overrides, .. } => overrides.clone(),
            other => panic!("{other:?}"),
        };
        let mut nodes = option::parse_subscription(
            r#"{"outbounds":[{"type":"trojan","tag":"tj","server":"example.com",
                "server_port":443,"password":"secret",
                "tls":{"enabled":true,"fragment":true}}]}"#,
        )
        .unwrap();
        option::apply_provider_overrides(&mut nodes[0], "p", &[], &overrides);
        match &nodes[0].kind {
            OutboundKind::Trojan { tls, .. } => {
                let tls = tls.as_ref().unwrap();
                (tls.fragment, tls.record_fragment)
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(apply(r#"{"fragment":false}"#), (false, false));
    assert_eq!(apply(r#"{"record_fragment":false}"#), (false, false));
    assert_eq!(apply(r#"{"fragment":"record"}"#), (false, true));
    assert_eq!(apply(r#"{"record_fragment":true}"#), (false, true));
    assert_eq!(apply(r#"{"fragment":"segment"}"#), (true, false));
    assert_eq!(apply(r#"{"insecure":true}"#), (true, false));
    let err = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "providers":[{"type":"remote","tag":"p","url":"https://example.com/sub",
              "override_tls":{"fragment":"segment","record_fragment":true}}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("mutually exclusive"), "{err}");
    let err = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "providers":[{"type":"remote","tag":"p","url":"https://example.com/sub",
              "override_tls":{"ech":{"query_server_name":"ech.example.com"}}}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("query_server_name"), "{err}");
}

#[tokio::test]
async fn provider_update_is_per_node() {
    // adapter/provider/update.go UpdateNodes: one broken node
    // retains its previous incarnation and aggregates an
    // error, other nodes still update; a tag conflicting with
    // a static outbound is skipped per node; a circular
    // detour dependency rejects the whole update unchanged.
    let echo = echo_server().await;
    let upstream = upstream_socks().await;
    let upstream2 = upstream_socks().await;
    let path = temp_path("per-node.json");
    let subscription = |changed_port: u16, broken: &str, extra: &str| {
        format!(
            r#"{{"outbounds":[
                {{"type":"socks","tag":"stable","server":"127.0.0.1","server_port":{}}},
                {{"type":"socks","tag":"changed","server":"127.0.0.1","server_port":{changed_port}}},
                {broken}
                {extra}
            ]}}"#,
            upstream.port()
        )
    };
    let broken_ok = format!(
        r#"{{"type":"socks","tag":"broken","server":"127.0.0.1","server_port":{}}}"#,
        upstream.port()
    );
    std::fs::write(&path, subscription(upstream.port(), &broken_ok, "")).unwrap();
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"socks","tag":"p/conflict","server":"127.0.0.1","server_port":{}}},
            {{"type":"selector","tag":"sel","providers":["p"],"default":"p/stable"}}
          ],
          "providers": [{{"type":"local","tag":"p","path":{}}}],
          "route": {{"final":"sel"}}
        }}"#,
        upstream.port(),
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    assert_eq!(
        engine.provider_nodes("p"),
        ["p/stable", "p/changed", "p/broken"]
    );
    assert_eq!(socks5_echo(proxy, echo, b"v1").await, b"v1");

    // changed moves to upstream2, broken becomes unbuildable
    // (vless without uuid): refresh errors, changed updates,
    // broken retains its old working node.
    std::fs::write(
        &path,
        subscription(
            upstream2.port(),
            r#"{"type":"vless","tag":"broken","server":"127.0.0.1","server_port":443}"#,
            "",
        ),
    )
    .unwrap();
    let err = engine.refresh_provider("p").await.unwrap_err().to_string();
    assert!(err.contains("p/broken"), "{err}");
    assert_eq!(
        engine.provider_nodes("p"),
        ["p/stable", "p/changed", "p/broken"]
    );
    engine.select("sel", "p/broken").unwrap();
    assert_eq!(socks5_echo(proxy, echo, b"retained").await, b"retained");
    engine.select("sel", "p/changed").unwrap();
    assert_eq!(socks5_echo(proxy, echo, b"changed").await, b"changed");

    // Broken node dropped from the subscription: clean update,
    // node leaves the group.
    std::fs::write(
        &path,
        format!(
            r#"{{"outbounds":[
                {{"type":"socks","tag":"stable","server":"127.0.0.1","server_port":{}}},
                {{"type":"socks","tag":"changed","server":"127.0.0.1","server_port":{}}}
            ]}}"#,
            upstream.port(),
            upstream2.port()
        ),
    )
    .unwrap();
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/stable", "p/changed"]);

    // A node conflicting with the static p/conflict outbound
    // is skipped per node; the rest still apply and the
    // static outbound is untouched.
    std::fs::write(
        &path,
        format!(
            r#"{{"outbounds":[
                {{"type":"socks","tag":"stable","server":"127.0.0.1","server_port":{}}},
                {{"type":"socks","tag":"conflict","server":"127.0.0.1","server_port":9}},
                {{"type":"socks","tag":"fresh","server":"127.0.0.1","server_port":{}}}
            ]}}"#,
            upstream.port(),
            upstream.port()
        ),
    )
    .unwrap();
    let err = engine.refresh_provider("p").await.unwrap_err().to_string();
    assert!(err.contains("conflicts with existing outbound"), "{err}");
    assert_eq!(engine.provider_nodes("p"), ["p/stable", "p/fresh"]);
    engine.select("sel", "p/fresh").unwrap();
    assert_eq!(socks5_echo(proxy, echo, b"fresh").await, b"fresh");

    // Circular detour dependency rejects the whole update:
    // previous nodes stay exactly as they were.
    std::fs::write(
        &path,
        format!(
            r#"{{"outbounds":[
                {{"type":"socks","tag":"a","server":"127.0.0.1","server_port":{},"detour":"b"}},
                {{"type":"socks","tag":"b","server":"127.0.0.1","server_port":{},"detour":"a"}}
            ]}}"#,
            upstream.port(),
            upstream.port()
        ),
    )
    .unwrap();
    let err = engine.refresh_provider("p").await.unwrap_err().to_string();
    assert!(err.contains("circular provider dependency"), "{err}");
    assert_eq!(engine.provider_nodes("p"), ["p/stable", "p/fresh"]);
    assert_eq!(socks5_echo(proxy, echo, b"kept").await, b"kept");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn inline_provider_conflict_is_per_node() {
    // Inline UpdateNodes failure still fails start (local
    // NewProviderInline), but the non-conflicting node is
    // applied and the static outbound is not overwritten.
    let upstream = upstream_socks().await;
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"socks","tag":"seed/node","server":"127.0.0.1","server_port":{}}},
            {{"type":"selector","tag":"sel","providers":["seed"],"default":"seed/good"}}
          ],
          "providers": [{{"type":"inline","tag":"seed","outbounds":[
            {{"type":"socks","tag":"node","server":"127.0.0.1","server_port":9}},
            {{"type":"socks","tag":"good","server":"127.0.0.1","server_port":{}}}
          ]}}],
          "route": {{"final":"sel"}}
        }}"#,
        upstream.port(),
        upstream.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    assert_eq!(engine.provider_nodes("seed"), ["seed/good"]);
    let err = engine.start_inbounds().await.unwrap_err().to_string();
    assert!(err.contains("conflicts with existing outbound"), "{err}");
}

/// Two providers sharing one subscription URL (one with
/// override_dialer) both load; reF1nd remote.go Update: a
/// manual update colliding with an in-flight fetch errors
/// immediately with "provider is updating".
#[tokio::test]
async fn remote_providers_same_url_both_load_manual_collision_errors() {
    let upstream = upstream_socks().await;
    let subscription = format!(
        r#"{{"outbounds":[{{"type":"socks","tag":"node","server":"127.0.0.1","server_port":{}}}]}}"#,
        upstream.port()
    );
    let state = Arc::new(Mutex::new(RemoteState {
        body: subscription,
        etag: "v1".into(),
        status: 200,
        ..Default::default()
    }));
    let server = remote_server(state).await;
    let json = format!(
        r#"{{
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "providers": [
            {{"type":"remote","tag":"p2","url":"http://{server}/sub",
              "update_interval":"-1s","health_check":{{"enabled":false}},
              "download_detour":"direct"}},
            {{"type":"remote","tag":"p3","url":"http://{server}/sub",
              "update_interval":"-1s","health_check":{{"enabled":false}},
              "download_detour":"direct",
              "override_dialer":{{"detour":"direct"}}}}
          ],
          "route": {{"final":"direct"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p2"), ["p2/node"]);
    assert_eq!(engine.provider_nodes("p3"), ["p3/node"]);
    // Update after success works again for both.
    engine.refresh_provider("p2").await.unwrap();
    engine.refresh_provider("p3").await.unwrap();
    // Concurrent manual updates: exactly one wins, the other
    // gets "provider is updating" (reF1nd semantics).
    let (a, b) = tokio::join!(engine.refresh_provider("p2"), engine.refresh_provider("p2"));
    let err = match (a, b) {
        (Ok(()), Err(e)) | (Err(e), Ok(())) => e.to_string(),
        other => panic!("expected one ok one updating error: {other:?}"),
    };
    assert!(err.contains("provider is updating"), "{err}");
    assert_eq!(engine.provider_nodes("p2"), ["p2/node"]);
}

/// A9: a provider update that removes a node cleans the
/// selector/urltest state naming it (explicit selection,
/// urltest selection + latencies, manual delays, history),
/// so the UI shows no ghost node and selection falls back
/// to a surviving member.
#[tokio::test]
async fn provider_node_removal_cleans_group_state() {
    let upstream = upstream_socks().await;
    // Probe target for the urltest group.
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe = probe_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = probe_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    let path = temp_path("removal.json");
    let subscription = |tags: &[&str]| {
        let nodes: Vec<String> = tags
            .iter()
            .map(|tag| {
                format!(
                    r#"{{"type":"socks","tag":"{tag}","server":"127.0.0.1","server_port":{}}}"#,
                    upstream.port()
                )
            })
            .collect();
        format!(r#"{{"outbounds":[{}]}}"#, nodes.join(","))
    };
    std::fs::write(&path, subscription(&["node", "other"])).unwrap();
    let json = format!(
        r#"{{
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"sel","providers":["p"],"default":"p/other"}},
            {{"type":"urltest","tag":"auto","providers":["p"],
              "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h"}}
          ],
          "providers": [{{"type":"local","tag":"p","path":{}}}],
          "route": {{"final":"sel"}}
        }}"#,
        probe.port(),
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    engine.select("sel", "p/node").unwrap();
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies.contains_key("p/node"), "{latencies:?}");
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("p/node"));

    // Node removed by the next provider update.
    std::fs::write(&path, subscription(&["other"])).unwrap();
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/other"]);
    assert!(
        !engine.selections().values().any(|v| v == "p/node"),
        "selector selection must not name removed node: {:?}",
        engine.selections()
    );
    assert_eq!(
        engine.urltest_selected("auto").as_deref(),
        Some("p/other"),
        "urltest must reselect a surviving member"
    );
    assert!(
        !engine.urltest_latencies("auto").contains_key("p/node"),
        "latencies must not name removed node: {:?}",
        engine.urltest_latencies("auto")
    );
    let groups = engine.groups_info();
    for group in &groups {
        assert!(
            !group.members.iter().any(|m| m == "p/node")
                && group.selected.as_deref() != Some("p/node")
                && !group.delays.contains_key("p/node"),
            "ghost node in group info: {group:?}"
        );
    }
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn batch108_cold_304_and_failed_refresh() {
    let state = Arc::new(Mutex::new(RemoteState {
        status: 304,
        ..Default::default()
    }));
    let server = remote_server(state.clone()).await;
    let cfg = format!(
        r#"{{"outbounds":[{{"type":"direct","tag":"d"}}],
    "providers":[{{"type":"remote","tag":"a","url":"http://{server}/synthetic","download_detour":"d","health_check":{{"enabled":false}}}}]}}"#
    );
    let cold = Engine::new(option::parse(&cfg).unwrap());
    let err = cold.start_inbounds().await.unwrap_err();
    assert!(err.to_string().contains("304"));
    assert!(cold.provider_updated_at("a").is_none());
    cold.close_tasks();
    {
        let mut data = state.lock().unwrap();
        data.status = 200;
        data.etag = "first".into();
        data.body = r#"{"outbounds":[{"type":"socks","tag":"unit","server":"127.0.0.1","server_port":1080}]}"#.into();
    }
    let engine = Engine::new(option::parse(&cfg).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(engine.provider_nodes("a"), ["a/unit"]);
    assert!(state
        .lock()
        .unwrap()
        .seen_user_agent
        .starts_with("sing-box "));
    engine.refresh_provider("a").await.unwrap();
    assert_eq!(state.lock().unwrap().seen_if_none_match, "first");
    let saved = engine.provider_updated_at("a").unwrap();
    state.lock().unwrap().status = 503;
    assert!(engine.refresh_provider("a").await.is_err());
    assert_eq!(engine.provider_updated_at("a"), Some(saved));
    assert_eq!(engine.provider_nodes("a"), ["a/unit"]);
    assert_eq!(engine.provider_subscription_info("a").unwrap().total, 100);
    engine.close_tasks();
}
