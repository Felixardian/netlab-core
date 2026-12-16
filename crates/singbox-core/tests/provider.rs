use singbox_core::Engine;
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
    let options = singbox_config::parse(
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
    let engine = Engine::new(singbox_config::parse(&json).unwrap());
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
    let engine = Engine::new(singbox_config::parse(&json).unwrap());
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
    let engine = Engine::new(singbox_config::parse(&json).unwrap());
    // Inline nodes exist before start; empty tag becomes seed/<index>.
    assert_eq!(engine.provider_nodes("seed"), ["seed/node", "seed/1"]);
    assert_eq!(engine.group_members("empty"), ["Compatible"]);
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    assert_eq!(socks5_echo(proxy, echo, b"inline").await, b"inline");
    assert!(engine.refresh_provider("seed").await.is_err());
}
