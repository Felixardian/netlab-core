//! services/experimental runtime: clash_api HTTP chain, cache_file
//! persistence across restart, log filtering, unimplemented
//! startup rejection, external UI, NTP sync (UDP gated).
//! Reference: experimental/clashapi/{server,configs,proxies}.go,
//! experimental/cachefile/cache.go, log/log.go, option/ntp.go.

use singbox::Engine;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("singbox-rust-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal HTTP/1.1 client: returns (status, body). For streaming
/// endpoints, reads until `needle` appears or timeout.
async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    secret: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(secret) = secret {
        req.push_str(&format!("Authorization: Bearer {secret}\r\n"));
    }
    if let Some(body) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(body) = body {
        req.push_str(body);
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut chunk)).await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some(pos) = text.find("\r\n\r\n") {
                    let head = &text[..pos];
                    if let Some(len) = head.lines().find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    }) {
                        if text.len() - (pos + 4) >= len {
                            break;
                        }
                    }
                    // Streaming endpoints: first JSON line is enough.
                    if text[pos + 4..].contains('\n') {
                        break;
                    }
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn clash_config(echo: SocketAddr, ui_dir: &std::path::Path) -> String {
    format!(
        r#"{{
          "log": {{"level": "info"}},
          "inbounds": [{{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}}],
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "block", "tag": "block"}},
            {{"type": "selector", "tag": "sel", "outbounds": ["direct", "block"], "default": "direct"}}
          ],
          "route": {{
            "rules": [{{"clash_mode": "Global", "action": "route", "outbound": "block"}}],
            "final": "sel"
          }},
          "experimental": {{
            "clash_api": {{
              "external_controller": "127.0.0.1:0",
              "external_ui": "{}",
              "secret": "s3cret",
              "default_mode": "Rule"
            }}
          }}
        }}"#,
        ui_dir.display()
    )
    .replace("ECHO", &echo.to_string())
}

#[tokio::test]
async fn clash_api_http_chain() {
    let echo = echo_server().await;
    let ui = temp_dir("ui");
    std::fs::write(ui.join("index.html"), "<h1>ui</h1>").unwrap();
    let options = option::parse(&clash_config(echo, &ui)).unwrap();
    let engine = Engine::new(options);
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");

    // secret auth (server.go authentication)
    let (status, _) = http(api, "GET", "/version", None, None).await;
    assert_eq!(status, 401);
    let (status, body) = http(api, "GET", "/version", Some("wrong"), None).await;
    assert_eq!(status, 401);
    assert!(body.contains("Unauthorized"), "{body}");
    let (status, body) = http(api, "GET", "/version", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    // Build-injected version (SING_BOX_VERSION or crate
    // version), not the hard-coded official baseline.
    let version_body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let version = version_body["version"].as_str().unwrap();
    assert!(version.starts_with("sing-box "), "{body}");
    assert_ne!(version, "sing-box 1.15.0-beta.4", "{body}");
    assert_eq!(version_body["premium"], true, "{body}");
    assert_eq!(version_body["meta"], true, "{body}");

    // chi: known path, unregistered method (PUT /configs
    // reload is not mounted without a ConfigChecker).
    let (status, _) = http(api, "PUT", "/configs", Some("s3cret"), Some("{}")).await;
    assert_eq!(status, 405);

    // external UI without auth, traversal rejected
    let (status, body) = http(api, "GET", "/ui/", None, None).await;
    assert_eq!(status, 200);
    assert!(body.contains("<h1>ui</h1>"), "{body}");
    let (status, _) = http(api, "GET", "/ui/../secret", None, None).await;
    assert_eq!(status, 404);
    // absolute-path and encoded traversal must not escape the root
    let (status, _) = http(api, "GET", "/ui//etc/passwd", None, None).await;
    assert_eq!(status, 404);
    let (status, _) = http(api, "GET", "/ui/%2e%2e/secret", None, None).await;
    assert_eq!(status, 404);
    // SPA fallback: extensionless route serves the app shell,
    // a missing asset stays 404
    let (status, body) = http(api, "GET", "/ui/proxies/group", None, None).await;
    assert_eq!(status, 200);
    assert!(body.contains("<h1>ui</h1>"), "{body}");
    let (status, _) = http(api, "GET", "/ui/assets/missing.js", None, None).await;
    assert_eq!(status, 404);

    // configs: mode list from rules, default Rule
    let (status, body) = http(api, "GET", "/configs", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    let configs: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(configs["mode"], "Rule");
    assert_eq!(configs["mode-list"], serde_json::json!(["Rule", "Global"]));
    assert_eq!(configs["log-level"], "info");

    // proxies: GLOBAL + selector now/all
    let (status, body) = http(api, "GET", "/proxies", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    let proxies: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(proxies["proxies"]["sel"]["now"], "direct");
    assert_eq!(
        proxies["proxies"]["sel"]["all"],
        serde_json::json!(["direct", "block"])
    );
    assert_eq!(proxies["proxies"]["GLOBAL"]["type"], "Fallback");
    assert_eq!(proxies["proxies"]["block"]["type"], "Reject");

    // rules + connections + traffic + logs shapes
    let (status, body) = http(api, "GET", "/rules", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    // Official clashapi/rules.go getRules: type is the rule
    // kind (default/logical), payload the rule String, proxy
    // the action String; no synthetic final/Match entry.
    let rules: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rules["rules"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(rules["rules"][0]["type"], "default", "{body}");
    assert_eq!(rules["rules"][0]["payload"], "clash_mode=Global", "{body}");
    assert_eq!(rules["rules"][0]["proxy"], "route(block)", "{body}");
    let (status, body) = http(api, "GET", "/providers/rules", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("\"providers\""), "{body}");
    let (status, _) = http(api, "POST", "/cache/fakeip/flush", Some("s3cret"), None).await;
    assert_eq!(status, 204);
    let (status, body) = http(api, "GET", "/connections", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("\"connections\""), "{body}");
    let (status, body) = http(api, "GET", "/traffic", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("\"up\""), "{body}");
    // /logs is a live observable subscription upstream: entries
    // from before subscribing are not replayed.
    let logs = tokio::spawn(http(api, "GET", "/logs?level=info", Some("s3cret"), None));
    for _ in 0..10 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        engine
            .logger()
            .log(singbox::LogLevel::Info, "live log probe");
        if logs.is_finished() {
            break;
        }
    }
    let (status, body) = logs.await.unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("live log probe"), "{body}");
    assert!(!body.contains("sing-box started"), "{body}");
    let (status, _) = http(api, "GET", "/logs?level=bogus", Some("s3cret"), None).await;
    assert_eq!(status, 400);
    // panel endpoints: memory/providers/group shapes
    let (status, body) = http(api, "GET", "/memory", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("\"inuse\""), "{body}");
    let (status, body) = http(api, "GET", "/providers/proxies", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("\"providers\""), "{body}");
    let (status, body) = http(api, "GET", "/group", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("\"sel\""), "{body}");
    // websocket upgrade (panels): token query auth + text frame
    {
        let mut stream = TcpStream::connect(api).await.unwrap();
        let req = format!(
            "GET /traffic?token=s3cret HTTP/1.1\r\nHost: {api}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        for _ in 0..10 {
            match tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut chunk))
                .await
            {
                Ok(Ok(n)) if n > 0 => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n")
                        && raw.len() > raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 6
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(text.contains("101 Switching Protocols"), "{text}");
        // RFC 6455 accept vector for the sample nonce.
        assert!(text.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "{text}");
        let frame_at = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(raw[frame_at], 0x81, "text frame opcode");
        let payload = String::from_utf8_lossy(&raw[frame_at + 2..]).into_owned();
        assert!(payload.contains("\"up\""), "{payload}");
    }

    // dial works in Rule mode via selector->direct
    let target = singbox::Target {
        host: echo.ip().to_string(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let mut stream = engine.dial(&target).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    let (status, body) = http(api, "GET", "/connections", Some("s3cret"), None).await;
    assert_eq!(status, 200);
    // B-T3: trafficcontrol tracker Chain is the reversed
    // OutboundChain (common/trafficcontrol/tracker.go
    // slices.Reverse): leaf first, then groups outward.
    assert!(body.contains("\"chains\":[\"direct\",\"sel\"]"), "{body}");
    assert!(body.contains("\"upload\":4"), "{body}");
    drop(stream);

    // PUT selector switch to block -> dial rejected
    let (status, _) = http(
        api,
        "PUT",
        "/proxies/sel",
        Some("s3cret"),
        Some(r#"{"name":"block"}"#),
    )
    .await;
    assert_eq!(status, 204);
    assert!(engine.dial(&target).await.is_err());
    // non-selector and unknown member errors (proxies.go)
    let (status, body) = http(
        api,
        "PUT",
        "/proxies/direct",
        Some("s3cret"),
        Some(r#"{"name":"block"}"#),
    )
    .await;
    assert_eq!(status, 400);
    assert!(body.contains("Must be a Selector"), "{body}");
    let (status, _) = http(
        api,
        "PUT",
        "/proxies/sel",
        Some("s3cret"),
        Some(r#"{"name":"nope"}"#),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = http(api, "GET", "/proxies/nope", Some("s3cret"), None).await;
    assert_eq!(status, 404);
    // switch back, then PATCH mode Global -> route rule blocks
    let (status, _) = http(
        api,
        "PUT",
        "/proxies/sel",
        Some("s3cret"),
        Some(r#"{"name":"direct"}"#),
    )
    .await;
    assert_eq!(status, 204);
    let (status, _) = http(
        api,
        "PATCH",
        "/configs",
        Some("s3cret"),
        Some(r#"{"mode":"global"}"#),
    )
    .await;
    assert_eq!(status, 204);
    assert_eq!(engine.clash_mode(), "Global");
    assert!(engine.dial(&target).await.is_err());
    // unknown mode is a no-op (clashmode SetMode)
    let (status, _) = http(
        api,
        "PATCH",
        "/configs",
        Some("s3cret"),
        Some(r#"{"mode":"Nope"}"#),
    )
    .await;
    assert_eq!(status, 204);
    assert_eq!(engine.clash_mode(), "Global");
    let _ = std::fs::remove_dir_all(&ui);
}

#[tokio::test]
async fn cache_file_persistence_across_restart() {
    let dir = temp_dir("cache");
    let cache_path = dir.join("cache.db");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "dns": {{
            "servers": [
              {{"type": "local", "tag": "local"}},
              {{"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15"}}
            ],
            "rules": [{{"domain_suffix": "example.com", "server": "fake"}}],
            "final": "local"
          }},
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "block", "tag": "block"}},
            {{"type": "selector", "tag": "sel", "outbounds": ["direct", "block"]}}
          ],
          "route": {{"rules": [{{"clash_mode": "Global", "action": "route", "outbound": "block"}}], "final": "sel", "default_domain_resolver": "local"}},
          "experimental": {{
            "cache_file": {{"enabled": true, "path": "{}", "cache_id": "test", "store_fakeip": true, "store_dns": true}},
            "clash_api": {{"default_mode": "Rule"}}
          }}
        }}"#,
        cache_path.display()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    engine.select("sel", "block").unwrap();
    engine.set_clash_mode("Global");
    let query = singbox::dns::Message::query(1, "example.com", 1);
    let resp = engine.dns_exchange(&query, "").await.unwrap();
    let fake_ip = resp.answers[0].ip().unwrap();
    drop(engine);

    // restart: selection, mode and fakeip mapping restored
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    assert_eq!(
        engine.selections().get("sel").map(String::as_str),
        Some("block")
    );
    assert_eq!(engine.clash_mode(), "Global");
    let resp = engine.dns_exchange(&query, "").await.unwrap();
    assert_eq!(resp.answers[0].ip().unwrap(), fake_ip);
    // bbolt binary cache: the fakeip domain is stored raw.
    let cache_bytes = std::fs::read(&cache_path).unwrap();
    assert!(
        cache_bytes
            .windows(b"example.com".len())
            .any(|w| w == b"example.com"),
        "cache.db does not contain the fakeip domain"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn log_level_filtering_and_file_output() {
    let dir = temp_dir("log");
    let log_path = dir.join("box.log");
    let config = format!(
        r#"{{
          "log": {{"level": "warn", "output": "{}", "timestamp": true}},
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "selector", "tag": "sel", "outbounds": ["direct"]}}
          ]
        }}"#,
        log_path.display()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    engine.select("sel", "direct").unwrap();
    // info messages filtered out at warn level
    assert!(engine.logger().entries().is_empty());
    let text = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(!text.contains("started"), "{text}");

    // invalid level is a parse error with upstream text
    let err = option::parse(r#"{"log": {"level": "verbose"}}"#).unwrap_err();
    assert!(
        err.to_string().contains("unknown log level: verbose"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unimplemented_services_listed_at_startup() {
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "services": [
        {"type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 9090,
         "dashboard": {"enabled": true, "download_url": "https://example.com/ui.zip"}},
        {"type": "derp", "tag": "derp", "listen_port": 8443,
         "mesh_with": [{"server": "derp.example.com"}]},
        {"type": "ccm", "tag": "ccm", "usages_path": "/tmp/usages.json"}
      ],
      "certificate_providers": [{"type": "tailscale", "tag": "ts", "endpoint": "ts-ep"}],
      "http_clients": [{"tag": "hc"}],
      "network_namespaces": [{"tag": "ns", "path": "/proc/self/ns/net"}],
      "experimental": {
        "v2ray_api": {"listen": "127.0.0.1:8080"},
        "debug": {"listen": "127.0.0.1:6060"},
        "observability": {"enabled": true}
      }
    }"#;
    // modeling/validation passes; startup lists everything
    let engine = Engine::new(option::parse(config).unwrap());
    let err = engine.start_services().await.unwrap_err().to_string();
    // api dashboard, derp mesh_with, ccm usages_path,
    // http_clients, network_namespaces, v2ray_api StatsService,
    // debug listen server and observability are
    // all implemented now; acme/cloudflare-origin-ca/tailscale
    // providers too (crates/box/tests/cert_provider.rs) — the
    // tailscale provider here points at a missing endpoint,
    // which lists at startup.
    assert!(
        err.contains("endpoint not found: ts-ep"),
        "missing tailscale provider problem in: {err}"
    );
    // unknown fields/types still fail at parse time
    assert!(option::parse(r#"{"services": [{"type": "nope"}]}"#).is_err());
    assert!(option::parse(r#"{"experimental": {"clash_api": {"bogus": 1}}}"#).is_err());
    assert!(option::parse(r#"{"ntp": {"bogus": 1}}"#).is_err());
    // Removed deep-processing extension: non-empty values fail
    // explicitly at parse; empty/disabled remnants still load.
    let removed = option::parse(
        r#"{"experimental": {"mitm": {"enabled": true}, "modules": [{"id": "m1", "enabled": true}]}}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(removed.contains("experimental.mitm"), "{removed}");
    assert!(removed.contains("experimental.modules"), "{removed}");
    assert!(removed.contains("removed from this kernel"), "{removed}");
    assert!(option::parse(
        r#"{"experimental": {"mitm": {"enabled": false}, "http_rewrite": {}, "scripts": {"enabled": false}, "modules": []}}"#
    )
    .is_ok());
}

#[tokio::test]
#[ignore]
async fn ntp_sync_real_udp() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    // Mock NTP server: mode 4, stratum 1, receive/transmit =
    // now (sing common/ntp offset uses both timestamps).
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = server.recv_from(&mut buf).await {
            assert!(n >= 48);
            // Request: LI=3, VN=4, Mode=3 (sing common/ntp
            // Exchange).
            assert_eq!(buf[0], 0b11_100_011);
            let mut resp = [0u8; 48];
            resp[0] = 0b00_100_100;
            resp[1] = 1;
            let unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            let secs = (unix.as_secs() + 2_208_988_800) as u32;
            resp[32..36].copy_from_slice(&secs.to_be_bytes());
            resp[40..44].copy_from_slice(&secs.to_be_bytes());
            let _ = server.send_to(&resp, peer).await;
        }
    });
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "ntp": {{"enabled": true, "server": "127.0.0.1", "server_port": {}, "interval": "1h"}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}]
        }}"#,
        addr.port()
    );
    let engine: Arc<Engine> = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    // First sync blocks startup (sing common/ntp Service.Start):
    // already synced before any manual sync.
    let status = engine.ntp_status();
    assert!(status.last_sync_unix.is_some(), "{status:?}");
    assert!(status.offset_ms.unwrap().abs() < 5000, "{status:?}");
    assert!(status.offset_nanos.is_some(), "{status:?}");
    let status = engine.ntp_sync_once().await.unwrap();
    assert!(status.last_sync_unix.is_some());
    assert!(status.offset_ms.unwrap().abs() < 5000, "{status:?}");
}

#[test]
fn ntp_option_defaults() {
    // sing common/ntp NewService defaults: time.apple.com,
    // port 123, interval 30m for unset/0/negative.
    let options = option::parse(r#"{"ntp": {"enabled": true}}"#).unwrap();
    assert_eq!(options.ntp.server_or_default(), "time.apple.com");
    assert_eq!(options.ntp.server_port_or_default(), 123);
    assert_eq!(
        options.ntp.interval_or_default(),
        std::time::Duration::from_secs(30 * 60)
    );
    let options = option::parse(
        r#"{"ntp": {"enabled": true, "server": "", "server_port": 0,
                    "interval": "-5s", "detour": "",
                    "domain_resolver": ""}}"#,
    )
    .unwrap();
    assert_eq!(options.ntp.server_or_default(), "time.apple.com");
    assert_eq!(options.ntp.server_port_or_default(), 123);
    assert_eq!(
        options.ntp.interval_or_default(),
        std::time::Duration::from_secs(30 * 60)
    );
    assert!(options.ntp.detour.is_none());
    assert!(options.ntp.domain_resolver.is_none());
    let options = option::parse(r#"{"ntp": {"enabled": true, "interval": "0s"}}"#).unwrap();
    assert_eq!(
        options.ntp.interval_or_default(),
        std::time::Duration::from_secs(30 * 60)
    );
    let options = option::parse(r#"{"ntp": {"enabled": true, "interval": "5m"}}"#).unwrap();
    assert_eq!(
        options.ntp.interval_or_default(),
        std::time::Duration::from_secs(5 * 60)
    );
}

#[tokio::test]
#[ignore]
async fn ntp_detour_and_unvalidated_response_real_udp() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    // Mock server replying with a kiss-of-death-shaped packet
    // (stratum 0, LI=3) whose clock is 2s ahead: upstream
    // Exchange never validates, offset = +2s.
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = server.recv_from(&mut buf).await {
            assert!(n >= 48);
            let mut resp = [0u8; 48];
            resp[0] = 0b11_100_100;
            resp[1] = 0;
            let unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            let secs = (unix.as_secs() + 2 + 2_208_988_800) as u32;
            resp[32..36].copy_from_slice(&secs.to_be_bytes());
            resp[40..44].copy_from_slice(&secs.to_be_bytes());
            let _ = server.send_to(&resp, peer).await;
        }
    });
    // detour through the direct outbound; write_to_system off
    // (enabling it would set the CI machine clock).
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "ntp": {{"enabled": true, "server": "127.0.0.1",
                   "server_port": {}, "interval": "1h",
                   "detour": "direct"}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}]
        }}"#,
        addr.port()
    );
    let engine: Arc<Engine> = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let status = engine.ntp_status();
    let offset_ms = status.offset_ms.expect("synced via detour");
    assert!((1000..3000).contains(&offset_ms), "{status:?}");
    // TimeService: corrected time is ~2s ahead of system time.
    let ahead = engine
        .time_now()
        .duration_since(std::time::SystemTime::now())
        .unwrap();
    assert!(ahead.as_millis() > 1000, "{ahead:?}");
}

/// C2 + N4: two engines in one process keep separate
/// certificate stores and NTP offsets (box.go registers
/// both per box context). The old process-global slots made
/// the last engine to start/sync win for every consumer.
#[tokio::test]
#[ignore]
async fn ntp_sync_real_udp_two_engines_keep_separate_cert_store_and_offset() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    async fn fake_ntp(offset_secs: i64) -> u16 {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                assert!(n >= 48);
                let mut resp = [0u8; 48];
                resp[0] = 0b00_100_100;
                resp[1] = 1;
                let unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap();
                let secs = (unix.as_secs() as i64 + offset_secs + 2_208_988_800) as u32;
                resp[32..36].copy_from_slice(&secs.to_be_bytes());
                resp[40..44].copy_from_slice(&secs.to_be_bytes());
                let _ = server.send_to(&resp, peer).await;
            }
        });
        port
    }
    let ahead_port = fake_ntp(2).await;
    let behind_port = fake_ntp(-2).await;
    let config = |store: &str, port: u16| {
        format!(
            r#"{{
              "log": {{"disabled": true}},
              "certificate": {{"store": "{store}"}},
              "ntp": {{"enabled": true, "server": "127.0.0.1",
                       "server_port": {port}, "interval": "1h"}},
              "outbounds": [{{"type": "direct", "tag": "direct"}}]
            }}"#
        )
    };
    // Start A first, then B: B must not replace A's store
    // or offset.
    let engine_a: Arc<Engine> = Engine::new(option::parse(&config("none", ahead_port)).unwrap());
    engine_a.start_services().await.unwrap();
    let engine_b: Arc<Engine> =
        Engine::new(option::parse(&config("mozilla", behind_port)).unwrap());
    engine_b.start_services().await.unwrap();

    let roots_a = engine_a
        .scope()
        .cert_store()
        .expect("engine A store")
        .roots()
        .unwrap();
    assert!(
        roots_a.is_empty(),
        "store none stays empty: {}",
        roots_a.len()
    );
    let roots_b = engine_b
        .scope()
        .cert_store()
        .expect("engine B store")
        .roots()
        .unwrap();
    assert_eq!(roots_b.len(), 173, "mozilla snapshot");

    let offset_a = engine_a.time_offset_nanos().expect("A synced");
    let offset_b = engine_b.time_offset_nanos().expect("B synced");
    assert!(
        (1_000_000_000..3_000_000_000).contains(&offset_a),
        "{offset_a}"
    );
    assert!(
        (-3_000_000_000..-1_000_000_000).contains(&offset_b),
        "{offset_b}"
    );
    let diff = engine_a
        .time_now()
        .duration_since(engine_b.time_now())
        .unwrap();
    assert!((3000..5000).contains(&diff.as_millis()), "{diff:?}");

    // A third engine without NTP reads the system clock and
    // does not inherit either offset; its plain system store
    // is its own.
    let engine_c: Arc<Engine> = Engine::new(
        option::parse(
            r#"{"log": {"disabled": true},
                "outbounds": [{"type": "direct", "tag": "direct"}]}"#,
        )
        .unwrap(),
    );
    engine_c.start_services().await.unwrap();
    assert_eq!(engine_c.time_offset_nanos(), None);
    assert!(engine_c
        .scope()
        .cert_store()
        .expect("engine C store")
        .is_plain_system());
    // A and B are untouched by C starting.
    assert_eq!(engine_a.time_offset_nanos(), Some(offset_a));
    assert!(engine_a
        .scope()
        .cert_store()
        .unwrap()
        .roots()
        .unwrap()
        .is_empty());
}

#[tokio::test]
#[ignore]
async fn udp_counting_and_protocol_dns_rule() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = server.recv_from(&mut buf).await {
            let _ = server.send_to(&buf[..n], peer).await;
        }
    });
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"}
      ],
      "route": {
        "rules": [{"protocol": "dns", "action": "route", "outbound": "block"}],
        "final": "direct"
      }
    }"#;
    let engine: Arc<Engine> = Engine::new(option::parse(config).unwrap());
    // protocol:dns metadata (set by TUN sniff marking) hits block.
    let dns_target = singbox::Target {
        host: addr.ip().to_string(),
        port: addr.port(),
        network: "udp".into(),
        inbound: "tun-in".into(),
        meta: singbox::TargetMeta {
            protocol: Some("dns".into()),
            ..Default::default()
        },
    };
    assert!(engine.listen_packet(&dns_target).await.is_err());
    // Plain UDP echoes and is counted in traffic + connections.
    let target = singbox::Target {
        meta: Default::default(),
        ..dns_target.clone()
    };
    let conn = engine.listen_packet(&target).await.unwrap();
    conn.send_to(
        b"hello-udp",
        &singbox::udp::UdpAddr::new(addr.ip().to_string(), addr.port()),
    )
    .await
    .unwrap();
    let (_, payload) = tokio::time::timeout(std::time::Duration::from_secs(30), conn.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload, b"hello-udp");
    let (up, down) = engine.traffic_totals();
    assert!(up >= 9 && down >= 9, "up={up} down={down}");
    let infos = engine.connections_info();
    assert!(
        infos
            .iter()
            .any(|i| i.network == "udp" && i.upload >= 9 && i.download >= 9),
        "{infos:?}"
    );
}

#[tokio::test]
async fn dialer_options_bind_and_timeout() {
    let echo = echo_server().await;
    // inet4_bind_address + keepalive + fast open + reuse + mark 0
    // dial through direct; connect_timeout tiny to a routable but
    // silent address fails fast with timeout wording.
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{
        "type": "direct", "tag": "direct",
        "inet4_bind_address": "127.0.0.1",
        "bind_address_no_port": true,
        "reuse_addr": true,
        "connect_timeout": "2s",
        "tcp_fast_open": true,
        "tcp_keep_alive": "30s",
        "tcp_keep_alive_interval": "10s",
        "tcp_keep_alive_count": 3,
        "udp_fragment": true,
        "udp_gso": false
      }],
      "route": {"final": "direct"}
    }"#;
    let engine: Arc<Engine> = Engine::new(option::parse(config).unwrap());
    let target = singbox::Target {
        host: echo.ip().to_string(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let mut stream = engine.dial(&target).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
    // network_type with no host interface inventory errors named.
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct", "network_type": ["wifi"]}],
      "route": {"final": "direct"}
    }"#;
    let engine: Arc<Engine> = Engine::new(option::parse(config).unwrap());
    let err = match engine.dial(&target).await {
        Ok(_) => panic!("expected network_type error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("network_type"), "{err}");
}

/// Stored-method zip, single top directory (GitHub archive shape).
fn make_ui_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for byte in data {
            crc ^= *byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[tokio::test]
async fn external_ui_download_serve_and_failure_does_not_block() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let zip = make_ui_zip(&[
        ("Yacd-meta-gh-pages/index.html", b"<h1>yacd</h1>"),
        ("Yacd-meta-gh-pages/assets/app.js", b"console.log(1)"),
    ]);
    let hits = Arc::new(AtomicUsize::new(0));
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    {
        let hits = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = server.accept().await {
                hits.fetch_add(1, Ordering::SeqCst);
                let zip = zip.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                raw.extend_from_slice(&chunk[..n]);
                                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nETag: \"ui1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        zip.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&zip).await;
                });
            }
        });
    }
    let base = temp_dir("external-ui");
    let ui_dir = base.join("ui"); // missing: must download, not fail startup
    let config = format!(
        r#"{{
          "log": {{"level": "info"}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"final": "direct"}},
          "experimental": {{
            "clash_api": {{
              "external_controller": "127.0.0.1:0",
              "external_ui": {ui:?},
              "external_ui_download_url": "http://{server_addr}/gh-pages.zip",
              "external_ui_http_client": {{"headers": {{"X-Test": "ui"}}}}
            }}
          }}
        }}"#,
        ui = ui_dir.to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    // Synchronous download (upstream server.go Start): the UI
    // is already in place when startup returns, no polling.
    let (status, body) = http(api, "GET", "/ui/", None, None).await;
    assert_eq!(status, 200);
    assert!(body.contains("<h1>yacd</h1>"), "{body}");
    assert!(ui_dir.join("assets/app.js").exists());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Restart with the managed directory present and the same
    // URL: no re-download.
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    let (status, body) = http(api, "GET", "/ui/", None, None).await;
    assert_eq!(status, 200);
    assert!(body.contains("<h1>yacd</h1>"), "{body}");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "existing UI re-downloaded");

    // Download failure (closed port, legacy detour field):
    // startup succeeds, API serves, UI reports not-ready.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);
    let missing_dir = base.join("ui-missing");
    let config = format!(
        r#"{{
          "log": {{"level": "info"}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"final": "direct"}},
          "experimental": {{
            "clash_api": {{
              "external_controller": "127.0.0.1:0",
              "external_ui": {ui:?},
              "external_ui_download_url": "http://{closed_addr}/gh-pages.zip",
              "external_ui_download_detour": "direct"
            }}
          }}
        }}"#,
        ui = missing_dir.to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    let (status, _) = http(api, "GET", "/version", None, None).await;
    assert_eq!(status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // not downloaded: explicit not-ready page, API unaffected
    let (status, body) = http(api, "GET", "/ui/", None, None).await;
    assert_eq!(status, 503);
    assert!(body.contains("not ready"), "{body}");
}

/// prism.13 stall history: empty external_ui dir + stalled
/// dashboard download held the client in "starting" for
/// minutes. The download is synchronous again (upstream),
/// with no hard cap; external_ui_download_timeout is the
/// opt-in bound that keeps a stall from holding startup.
#[tokio::test]
async fn external_ui_stalled_download_bounded_by_configured_timeout() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = server.accept().await {
            held.push(stream); // accept, never respond
        }
    });
    let base = temp_dir("external-ui-stall");
    let ui_dir = base.join("ui");
    let config = format!(
        r#"{{
          "log": {{"level": "info"}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"final": "direct"}},
          "experimental": {{
            "clash_api": {{
              "external_controller": "127.0.0.1:0",
              "external_ui": {ui:?},
              "external_ui_download_url": "http://{server_addr}/gh-pages.zip",
              "external_ui_download_timeout": "1s"
            }}
          }}
        }}"#,
        ui = ui_dir.to_string_lossy()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    let started = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_secs(10), engine.start_inbounds())
        .await
        .expect("startup blocked on external UI download")
        .unwrap();
    // Bounded by the configured 1s, not instant (synchronous)
    // and not the old hard 300s cap.
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(900),
        "download was not synchronous: {:?}",
        started.elapsed()
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    let api = engine.clash_api_addr().expect("clash api bound");
    let (status, _) = http(api, "GET", "/version", None, None).await;
    assert_eq!(status, 200);
    // Timed-out download: UI not ready, API unaffected.
    let (status, body) = http(api, "GET", "/ui/", None, None).await;
    assert_eq!(status, 503);
    assert!(body.contains("not ready"), "{body}");
    // Invalid timeout is a config error, never silently ignored.
    let bad = config.replace(
        r#""external_ui_download_timeout": "1s""#,
        r#""external_ui_download_timeout": "soon""#,
    );
    assert!(option::parse(&bad).is_err());
}

/// Selection of a provider node must survive restart: providers
/// load after services, so membership validation at cache
/// restore time dropped it and the group reset to default.
#[tokio::test]
async fn selector_provider_member_selection_restored() {
    let dir = temp_dir("cache-provider-sel");
    let cache_path = dir.join("cache.db");
    std::fs::write(
        &cache_path,
        r#"{"version":1,"namespaces":{"test":{"selected":{"sel":"prov/node-a"}}}}"#,
    )
    .unwrap();
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "selector", "tag": "sel", "outbounds": ["direct"],
              "providers": ["prov"], "default": "direct"}}
          ],
          "providers": [
            {{"type": "inline", "tag": "prov", "outbounds": [
              {{"type": "direct", "tag": "node-a"}}
            ]}}
          ],
          "route": {{"final": "sel"}},
          "experimental": {{
            "cache_file": {{"enabled": true, "path": "{}", "cache_id": "test"}}
          }}
        }}"#,
        cache_path.display()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    assert_eq!(
        engine.selections().get("sel").map(String::as_str),
        Some("prov/node-a")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Stopped-state node switch: a preview engine has not
/// loaded providers, so provider nodes are absent from
/// group members. Selecting one must still record the
/// explicit selection (carried over the start rebuild);
/// a selector without providers keeps strict membership.
#[tokio::test]
async fn selector_select_provider_node_before_start() {
    let dir = temp_dir("cache-provider-preselect");
    let provider_path = dir.join("provider.json");
    std::fs::write(
        &provider_path,
        r#"{"outbounds":[{"type":"socks","tag":"node","server":"127.0.0.1","server_port":9}]}"#,
    )
    .unwrap();
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "selector", "tag": "sel", "outbounds": ["direct"],
              "providers": ["p"], "default": "direct"}},
            {{"type": "selector", "tag": "plain", "outbounds": ["direct"],
              "default": "direct"}}
          ],
          "providers": [
            {{"type": "local", "tag": "p", "path": {}}}
          ],
          "route": {{"final": "sel"}}
        }}"#,
        serde_json::to_string(&provider_path.to_string_lossy()).unwrap()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    // Not started: provider nodes not in members yet.
    engine.select("sel", "p/node").unwrap();
    assert_eq!(
        engine.selections().get("sel").map(String::as_str),
        Some("p/node")
    );
    assert!(engine.select("plain", "p/node").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Clash panel group speed test: GET /group/{name}/delay must
/// probe every member and return a member -> delay map, and
/// tags containing '/' (percent-encoded by panels) must route.
/// Regression: it probed only the selected leaf, returned
/// {"delay": n}, and split names at the first '/', so panel
/// group tests showed no delay for (almost) every node.
#[tokio::test]
async fn clash_group_delay_returns_member_map() {
    // Probe target answering HEAD with 204.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe = listener.local_addr().unwrap();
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
    // urltest group: clash getGroupDelay probes the group's
    // configured link (api_meta_group.go URLTest(ctx)); the
    // panel query url below is http and would be discarded
    // for a selector group, so the group link carries the
    // local probe target.
    let config = format!(
        r#"{{
      "log": {{"disabled": true}},
      "inbounds": [{{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}}],
      "outbounds": [
        {{"type": "direct", "tag": "di/rect"}},
        {{"type": "block", "tag": "block"}},
        {{"type": "urltest", "tag": "sel/ect", "outbounds": ["di/rect", "block"],
         "url": "http://127.0.0.1:{}/", "interval": "1h", "idle_timeout": "2h"}}
      ],
      "route": {{"final": "sel/ect"}},
      "experimental": {{"clash_api": {{"external_controller": "127.0.0.1:0"}}}}
    }}"#,
        probe.port()
    );
    let config = config.as_str();
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    let url = format!("http%3A%2F%2F127.0.0.1%3A{}%2F", probe.port());
    // A checking conflict returns an empty result immediately
    // upstream (urlTestGroup.urlTest): retry until the
    // group check actually runs.
    let mut status_body = (0, String::new());
    for _ in 0..50 {
        status_body = http(
            api,
            "GET",
            &format!("/group/sel%2Fect/delay?url={url}&timeout=5000"),
            None,
            None,
        )
        .await;
        if status_body.1.contains("di/rect") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (status, body) = status_body;
    assert_eq!(status, 200, "{body}");
    let delays: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(delays["di/rect"].as_u64().is_some_and(|d| d >= 1), "{body}");
    assert!(delays.get("block").is_none(), "{body}");
    assert!(delays.get("delay").is_none(), "{body}");
    // History backfilled for panels + app group view.
    let (status, body) = http(api, "GET", "/proxies/di%2Frect", None, None).await;
    assert_eq!(status, 200, "{body}");
    let info: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(info["history"][0]["delay"], delays["di/rect"], "{body}");
    let groups = engine.groups_info();
    let sel = groups.iter().find(|g| g.tag == "sel/ect").unwrap();
    assert!(sel.delays.contains_key("di/rect"), "{:?}", sel.delays);
    // Single-node delay with a slash tag routes, but an
    // http:// query url is discarded upstream
    // (proxies.go getProxyDelay url = ""), so this probes
    // the default generate_204 link through direct and
    // cannot succeed against the local target; the fixed
    // failure text must not leak probe internals.
    let (status, body) = http(
        api,
        "GET",
        &format!("/proxies/di%2Frect/delay?url={url}&timeout=1"),
        None,
        None,
    )
    .await;
    assert!(
        status == 503 || status == 504,
        "http url must be discarded, got {status}: {body}"
    );
    assert!(
        body.contains("An error occurred in the delay test") || body.contains("Timeout"),
        "{body}"
    );
}

#[tokio::test]
async fn fakeip_mappings_survive_concurrent_queries_and_restart() {
    // Durable lease batch 1: concurrent fakeip
    // allocations group-commit and are acked before the
    // DNS answer; every mapping must survive restart
    // with the same address (no reallocation, no reuse).
    let dir = temp_dir("fakeip-concurrent");
    let cache_path = dir.join("cache.db");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "dns": {{
            "servers": [
              {{"type": "local", "tag": "local"}},
              {{"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15"}}
            ],
            "rules": [{{"domain_suffix": "example.com", "server": "fake"}}],
            "final": "local"
          }},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"default_domain_resolver": "local"}},
          "experimental": {{
            "cache_file": {{"enabled": true, "path": "{}", "cache_id": "test", "store_fakeip": true}}
          }}
        }}"#,
        cache_path.display()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let mut joins = Vec::new();
    for i in 0..64u16 {
        let engine = engine.clone();
        joins.push(tokio::spawn(async move {
            let query = singbox::dns::Message::query(i, &format!("host{i}.example.com"), 1);
            let resp = engine.dns_exchange(&query, "").await.unwrap();
            (i, resp.answers[0].ip().unwrap())
        }));
    }
    let mut expected = std::collections::HashMap::new();
    for join in joins {
        let (i, ip) = join.await.unwrap();
        expected.insert(i, ip);
    }
    drop(engine);

    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    for (i, ip) in expected {
        let query = singbox::dns::Message::query(i, &format!("host{i}.example.com"), 1);
        let resp = engine.dns_exchange(&query, "").await.unwrap();
        assert_eq!(resp.answers[0].ip().unwrap(), ip, "host{i} mapping lost");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fakeip_lease_pool_exhaustion_is_servfail_without_reuse() {
    // Durable lease batch 1: a /30 pool has one usable
    // address. The second domain gets SERVFAIL (rcode 2,
    // no answer) instead of evicting/reusing the first
    // owner's address, and the owner keeps resolving.
    let dir = temp_dir("fakeip-lease-servfail");
    let cache_path = dir.join("cache.db");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "dns": {{
            "servers": [
              {{"type": "local", "tag": "local"}},
              {{"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/30"}}
            ],
            "rules": [{{"domain_suffix": "example.com", "server": "fake"}}],
            "final": "local"
          }},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "route": {{"default_domain_resolver": "local"}},
          "experimental": {{
            "cache_file": {{"enabled": true, "path": "{}", "cache_id": "test", "store_fakeip": true}}
          }}
        }}"#,
        cache_path.display()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    let resp = engine
        .dns_exchange(&singbox::dns::Message::query(1, "a.example.com", 1), "")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 0);
    assert_eq!(resp.answers[0].ip().unwrap().to_string(), "198.18.0.2");
    let resp = engine
        .dns_exchange(&singbox::dns::Message::query(2, "b.example.com", 1), "")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 2, "pool exhaustion must SERVFAIL");
    assert!(resp.answers.is_empty());
    let resp = engine
        .dns_exchange(&singbox::dns::Message::query(3, "a.example.com", 1), "")
        .await
        .unwrap();
    assert_eq!(
        resp.answers[0].ip().unwrap().to_string(),
        "198.18.0.2",
        "owner evicted by exhausted allocation"
    );
    drop(engine);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Clash API subscription refresh (experimental/clashapi/
/// provider.go updateProvider) with the download http_client
/// detouring through a selector whose selected member is an
/// empty direct outbound: upstream detour.go only rejects a
/// detour that IS an empty direct, so the refresh must work.
/// Also covers the /providers/{name} alias, updatedAt /
/// subscriptionInfo in the provider list, error status on a
/// failed refresh, and selector switching + urltest + dial
/// after the refresh (switch-crash regression).
#[tokio::test]
async fn clash_api_provider_refresh_and_selector_switch() {
    use std::sync::Mutex;
    let echo = echo_server().await;
    // Upstream socks the subscription nodes point at.
    let upstream = {
        let options = option::parse(
            r#"{"dns":{"servers":[{"type":"local","tag":"local"}],"final":"local"},
                "inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
                "outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        let engine = Engine::new(options);
        let addrs = engine.start_inbounds().await.unwrap();
        *addrs.values().next().unwrap()
    };
    let subscription = |tag: &str| {
        format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"{tag}","server":"127.0.0.1","server_port":{}}}]}}"#,
            upstream.port()
        )
    };
    // Mock subscription server with swappable body/status.
    let state = Arc::new(Mutex::new((200u16, subscription("node-a"))));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sub_addr = listener.local_addr().unwrap();
    {
        let state = state.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = state.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let (status, body) = state.lock().unwrap().clone();
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nsubscription-userinfo: upload=1; download=2; total=100; expire=1893456000;\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
    }
    let json = format!(
        r#"{{
          "dns": {{"servers":[{{"type":"local","tag":"local"}}],"final":"local"}},
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"Proxy","outbounds":["direct"],"providers":["p"],"default":"direct"}},
            {{"type":"urltest","tag":"auto","providers":["p"],"url":"http://{sub_addr}/generate_204","interval":"3m"}}
          ],
          "providers": [{{"type":"remote","tag":"p","url":"http://{sub_addr}/sub",
                         "update_interval":"-1s",
                         "http_client":{{"detour":"Proxy"}}}}],
          "route": {{"final":"Proxy"}},
          "experimental": {{"clash_api": {{"external_controller":"127.0.0.1:0"}}}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    assert_eq!(engine.provider_nodes("p"), ["p/node-a"]);

    // Provider list carries real updatedAt + subscriptionInfo.
    let (status, body) = http(api, "GET", "/providers/proxies", None, None).await;
    assert_eq!(status, 200);
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    let info = &list["providers"]["p"];
    assert_ne!(info["updatedAt"], "1970-01-01T00:00:00Z", "{body}");
    assert_eq!(info["subscriptionInfo"]["Total"], 100, "{body}");
    // providerInfo.proxies carries the provider's own nodes
    // (provider.go); empty here made panels show 0/0.
    let proxies = info["proxies"].as_array().expect("proxies array");
    assert_eq!(proxies.len(), 1, "{body}");
    assert_eq!(proxies[0]["name"], "p/node-a", "{body}");
    assert_eq!(proxies[0]["type"], "SOCKS", "{body}");
    assert_eq!(proxies[0]["alive"], true, "{body}");
    assert!(proxies[0]["history"].is_array(), "{body}");
    assert!(proxies[0]["udp"].is_boolean(), "{body}");
    // Single-provider GET serves the same providerInfo shape.
    let (status, body) = http(api, "GET", "/providers/proxies/p", None, None).await;
    assert_eq!(status, 200);
    let single: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(single["proxies"][0]["name"], "p/node-a", "{body}");

    // Subscription changes; PUT refresh via the official route
    // picks up the new node even though Proxy currently selects
    // the empty direct outbound.
    state.lock().unwrap().1 = subscription("node-b");
    let (status, _) = http(api, "PUT", "/providers/proxies/p", None, None).await;
    assert_eq!(status, 204);
    assert_eq!(engine.provider_nodes("p"), ["p/node-b"]);
    assert!(engine
        .group_members("Proxy")
        .contains(&"p/node-b".to_string()));
    let (status, body) = http(api, "GET", "/providers/proxies", None, None).await;
    assert_eq!(status, 200);
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        list["providers"]["p"]["proxies"][0]["name"], "p/node-b",
        "{body}"
    );

    // Alias route refreshes too.
    state.lock().unwrap().1 = subscription("node-c");
    let (status, _) = http(api, "PUT", "/providers/p", None, None).await;
    assert_eq!(status, 204);
    assert_eq!(engine.provider_nodes("p"), ["p/node-c"]);

    // Unknown provider 404; failed refresh 503 and old nodes kept
    // (provider.go updateProvider).
    let (status, _) = http(api, "PUT", "/providers/proxies/nope", None, None).await;
    assert_eq!(status, 404);
    state.lock().unwrap().0 = 500;
    let (status, _) = http(api, "PUT", "/providers/proxies/p", None, None).await;
    assert_eq!(status, 503);
    assert_eq!(engine.provider_nodes("p"), ["p/node-c"]);
    state.lock().unwrap().0 = 200;

    // Selector switch regression: switch to the provider node,
    // urltest the group, dial through, switch back — no panic,
    // traffic flows both ways.
    let target = singbox::Target {
        host: echo.ip().to_string(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    for member in ["p/node-c", "direct", "p/node-c"] {
        let (status, _) = http(
            api,
            "PUT",
            "/proxies/Proxy",
            None,
            Some(&format!(r#"{{"name":"{member}"}}"#)),
        )
        .await;
        assert_eq!(status, 204, "switch to {member}");
        let delays = engine.urltest_check("auto").await.unwrap();
        assert!(delays.contains_key("p/node-c"), "{delays:?}");
        let mut stream = engine.dial(&target).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
    }
}

/// Concurrency regression: selector switching while a urltest
/// batch and provider refresh run concurrently must not panic,
/// deadlock, or corrupt selections (device crash report:
/// switching during speed test / reload).
#[tokio::test]
async fn selector_switch_concurrent_with_urltest_and_refresh() {
    let echo = echo_server().await;
    let json = format!(
        r#"{{
          "dns": {{"servers":[{{"type":"local","tag":"local"}}],"final":"local"}},
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"direct","tag":"direct2"}},
            {{"type":"selector","tag":"Proxy","outbounds":["direct","direct2"],"default":"direct"}},
            {{"type":"urltest","tag":"auto","outbounds":["direct","direct2"],"url":"http://{echo}/","interval":"3m"}}
          ],
          "route": {{"final":"Proxy"}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let engine = engine.clone();
        tasks.push(tokio::spawn(async move {
            for round in 0..20 {
                let member = if (i + round) % 2 == 0 {
                    "direct"
                } else {
                    "direct2"
                };
                engine.select("Proxy", member).unwrap();
                if round % 5 == 0 {
                    let _ = engine.urltest_check("auto").await;
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    // Selection is one of the members and dial still works.
    let selected = engine.selections().get("Proxy").cloned().unwrap();
    assert!(["direct", "direct2"].contains(&selected.as_str()));
    let target = singbox::Target {
        host: echo.ip().to_string(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let mut stream = engine.dial(&target).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
}

#[tokio::test]
async fn clash_api_slash_tags_in_providers() {
    // Panels percent-encode slash tags (geosite%2Fgoogle);
    // upstream chi /{name} + getEscapeParam unescapes them.
    // Our decoded-path routing must resolve the whole rest as
    // the tag for rule providers, proxy providers (incl.
    // /healthcheck) and proxies, in both encoded and raw form.
    use std::sync::Mutex;
    let hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let hits = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hits = hits.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
                    hits.lock().unwrap().push(path.clone());
                    let body = if path.starts_with("/rs") {
                        r#"{"version":3,"rules":[{"domain_suffix":"example.test"}]}"#
                    } else {
                        r#"{"outbounds":[{"type":"socks","tag":"node-a","server":"127.0.0.1","server_port":9}]}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
    }
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"Proxy","outbounds":["direct"],"providers":["sub/one"],"default":"direct"}}
          ],
          "providers": [{{"type":"remote","tag":"sub/one","url":"http://{addr}/sub",
                         "update_interval":"-1s","download_detour":"direct"}}],
          "route": {{
            "rule_set": [{{"type":"remote","tag":"geosite/google","format":"source",
                           "url":"http://{addr}/rs.json","update_interval":"1h",
                           "download_detour":"direct"}}],
            "rules": [{{"rule_set":["geosite/google"],"outbound":"direct"}}],
            "final": "Proxy"
          }},
          "experimental": {{"clash_api": {{"external_controller":"127.0.0.1:0"}}}}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    assert_eq!(engine.provider_nodes("sub/one"), ["sub/one/node-a"]);

    // Rule provider: encoded and raw slash, GET + PUT refresh.
    for path in [
        "/providers/rules/geosite%2Fgoogle",
        "/providers/rules/geosite/google",
    ] {
        let (status, body) = http(api, "GET", path, None, None).await;
        assert_eq!(status, 200, "GET {path}: {body}");
        let info: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(info["name"], "geosite/google", "{body}");
        // reF1nd ruleSetInfo: vehicleType=ToUpper(Type),
        // behavior=ToUpper(Format), no format field.
        assert_eq!(info["vehicleType"], "REMOTE", "{body}");
        assert_eq!(info["behavior"], "SOURCE", "{body}");
        assert!(info.get("format").is_none(), "{body}");
        let before = hits
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.starts_with("/rs"))
            .count();
        let (status, body) = http(api, "PUT", path, None, None).await;
        assert_eq!(status, 204, "PUT {path}: {body}");
        let after = hits
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.starts_with("/rs"))
            .count();
        assert!(after > before, "PUT {path} must refetch the rule-set");
    }
    let (status, _) = http(api, "PUT", "/providers/rules/geosite/nope", None, None).await;
    assert_eq!(status, 404);

    // Proxy provider with slash tag: GET, PUT, healthcheck.
    for path in ["/providers/proxies/sub%2Fone", "/providers/proxies/sub/one"] {
        let (status, body) = http(api, "GET", path, None, None).await;
        assert_eq!(status, 200, "GET {path}: {body}");
        let info: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(info["proxies"][0]["name"], "sub/one/node-a", "{body}");
        let (status, _) = http(api, "PUT", path, None, None).await;
        assert_eq!(status, 204, "PUT {path}");
        let (status, _) = http(api, "GET", &format!("{path}/healthcheck"), None, None).await;
        assert_eq!(status, 204, "healthcheck {path}");
    }

    // Provider node itself via /proxies/{name} (slash name).
    let (status, body) = http(api, "GET", "/proxies/sub%2Fone%2Fnode-a", None, None).await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn cache_file_reused_while_previous_engine_alive() {
    // Restart/reload racing the previous engine's detached
    // tasks: the old CacheFile Arc (and its lifetime flock)
    // is still alive when the new engine starts services.
    // The new start must reuse the in-process instance
    // instead of burning the 10x1s lock retries and
    // failing the services stage.
    let dir = temp_dir("cache-reuse");
    let cache_path = dir.join("cache.db");
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "dns": {{"servers": [{{"type": "local", "tag": "local"}}], "final": "local"}},
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "block", "tag": "block"}},
            {{"type": "selector", "tag": "sel", "outbounds": ["direct", "block"]}}
          ],
          "route": {{"final": "sel"}},
          "experimental": {{
            "cache_file": {{"enabled": true, "path": "{}", "cache_id": "test"}}
          }}
        }}"#,
        cache_path.display()
    );
    let first = Engine::new(option::parse(&config).unwrap());
    first.start_services().await.unwrap();
    first.select("sel", "block").unwrap();
    // first stays alive (holds the flock) while second starts.
    let second = Engine::new(option::parse(&config).unwrap());
    let started = std::time::Instant::now();
    second.start_services().await.unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "second start waited on the cache lock: {:?}",
        started.elapsed()
    );
    assert_eq!(
        second.selections().get("sel").map(String::as_str),
        Some("block")
    );
}

/// reF1nd clashapi alignment batch: /group key + non-group
/// 404, vehicleType Remote/Local/Inline, provider
/// single-node healthcheck, inline/local update 204,
/// rule-provider remote failure 500, PUT /configs reload
/// gating, /dns/query shape errors, `+` in path tags,
/// endpoint type names, alive/history truthfulness.
#[tokio::test]
async fn clash_api_refind_alignment() {
    let dir = temp_dir("clash-align");
    let local_path = dir.join("provider.json");
    std::fs::write(
        &local_path,
        r#"{"outbounds":[{"type":"socks","tag":"loc-node","server":"127.0.0.1","server_port":1080}]}"#,
    )
    .unwrap();
    // Remote rule-set seeds from its cache path (A4
    // fail-closed: unseeded initial fetch failure would
    // fail startup); PUT update still hits the dead URL.
    let rs_seed_path = dir.join("rem-rs.json");
    std::fs::write(
        &rs_seed_path,
        r#"{"version":3,"rules":[{"domain_suffix":"seed.test"}]}"#,
    )
    .unwrap();
    let config = r#"{
      "log": {"disabled": true},
      "dns": {"servers": [{"type": "hosts", "tag": "hosts",
                "predefined": {"example.com": ["192.0.2.1"]}}],
              "final": "hosts"},
      "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}],
      "outbounds": [
        {"type": "direct", "tag": "a+b"},
        {"type": "block", "tag": "block"},
        {"type": "selector", "tag": "sel", "outbounds": ["a+b", "block"],
         "providers": ["inl"], "default": "a+b"},
        {"type": "loadbalance", "tag": "lb", "outbounds": ["a+b"]}
      ],
      "providers": [
        {"type": "inline", "tag": "inl", "outbounds": [
          {"type": "direct", "tag": "node-a"}]},
        {"type": "local", "tag": "loc", "path": "__LOCAL__"}
      ],
      "route": {
        "rule_set": [
          {"type": "inline", "tag": "inl-rs", "rules": [{"domain": ["example.com"]}]},
          {"type": "remote", "tag": "rem-rs", "format": "source",
           "url": "http://127.0.0.1:1/rs.json", "update_interval": "1h",
           "path": "__RS_SEED__", "download_detour": "a+b"}
        ],
        "rules": [{"rule_set": ["inl-rs"], "outbound": "a+b"}],
        "final": "sel"
      },
      "experimental": {"clash_api": {"external_controller": "127.0.0.1:0"}}
    }"#
    .replace("__LOCAL__", &local_path.display().to_string())
    .replace("__RS_SEED__", &rs_seed_path.display().to_string());
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");

    // getGroups: "proxies" key, groups only.
    let (status, body) = http(api, "GET", "/group", None, None).await;
    assert_eq!(status, 200, "{body}");
    let groups: serde_json::Value = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = groups["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["sel", "lb"], "{body}");
    assert!(groups.get("groups").is_none(), "{body}");
    // loadbalance now is "" (Selected() is nil upstream).
    assert_eq!(groups["proxies"][1]["now"], "", "{body}");

    // getGroup: non-group outbound is 404, group is 200.
    let (status, _) = http(api, "GET", "/group/a%2Bb", None, None).await;
    assert_eq!(status, 404);
    let (status, _) = http(api, "GET", "/group/a%2Bb/delay?timeout=100", None, None).await;
    assert_eq!(status, 404);
    let (status, body) = http(api, "GET", "/group/sel", None, None).await;
    assert_eq!(status, 200, "{body}");

    // `+` in a path tag is a literal plus, not a space.
    let (status, body) = http(api, "GET", "/proxies/a+b", None, None).await;
    assert_eq!(status, 200, "{body}");
    let info: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(info["name"], "a+b", "{body}");
    // alive/history reflect real probes (the loadbalance
    // group may already have probed this member).
    assert!(info["alive"].is_boolean(), "{body}");
    assert!(info["history"].is_array(), "{body}");

    // vehicleType Remote/Local/Inline + inline/local PUT 204.
    let (status, body) = http(api, "GET", "/providers/proxies", None, None).await;
    assert_eq!(status, 200, "{body}");
    let providers: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        providers["providers"]["inl"]["vehicleType"], "Inline",
        "{body}"
    );
    assert_eq!(
        providers["providers"]["loc"]["vehicleType"], "Local",
        "{body}"
    );
    for path in ["/providers/proxies/inl", "/providers/proxies/loc"] {
        let (status, body) = http(api, "PUT", path, None, None).await;
        assert_eq!(status, 204, "PUT {path}: {body}");
    }

    // Single-node healthcheck routes to getProxyDelay;
    // unknown node/provider 404. https to a dead port fails
    // fast with the fixed text; alive flips false.
    let (status, body) = http(
        api,
        "GET",
        "/providers/proxies/inl/inl%2Fnode-a/healthcheck?url=https%3A%2F%2F127.0.0.1%3A1%2F&timeout=3000",
        None,
        None,
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert!(
        body.contains("An error occurred in the delay test"),
        "{body}"
    );
    let (status, body) = http(api, "GET", "/proxies/inl%2Fnode-a", None, None).await;
    assert_eq!(status, 200, "{body}");
    let info: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(info["alive"], false, "{body}");
    assert_eq!(info["history"], serde_json::json!([]), "{body}");
    let (status, _) = http(
        api,
        "GET",
        "/providers/proxies/inl/nope/healthcheck?timeout=100",
        None,
        None,
    )
    .await;
    assert_eq!(status, 404);

    // Rule providers: inline PUT 204, remote failure 500.
    let (status, _) = http(api, "PUT", "/providers/rules/inl-rs", None, None).await;
    assert_eq!(status, 204);
    let (status, body) = http(api, "PUT", "/providers/rules/rem-rs", None, None).await;
    assert_eq!(status, 500, "{body}");

    // PUT /configs without a checker is 405; with one it
    // validates body, checks, answers 204 and notifies.
    let (status, _) = http(api, "PUT", "/configs", None, Some("{}")).await;
    assert_eq!(status, 405);
    let notify = engine.config_reload_notify();
    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    engine.set_config_reload_checker(Some(std::sync::Arc::new(|| Ok(()))));
    let (status, body) = http(
        api,
        "PUT",
        "/configs",
        None,
        Some(r#"{"path":"/tmp/other.json"}"#),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("only reloading"), "{body}");
    let (status, _) = http(api, "PUT", "/configs", None, Some("{}")).await;
    assert_eq!(status, 204);
    tokio::time::timeout(std::time::Duration::from_secs(2), notified)
        .await
        .expect("reload notify fired");
    engine.set_config_reload_checker(Some(std::sync::Arc::new(|| Err("bad config".to_string()))));
    let (status, body) = http(api, "PUT", "/configs", None, Some("")).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("bad config"), "{body}");

    // /dns/query: invalid type 400, shape on success.
    let (status, body) = http(
        api,
        "GET",
        "/dns/query?name=example.com&type=BOGUS",
        None,
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("invalid query type"), "{body}");
    let (status, body) = http(api, "GET", "/dns/query?name=example.com&type=A", None, None).await;
    assert_eq!(status, 200, "{body}");
    let dns: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(dns["Server"], "internal", "{body}");
    assert_eq!(dns["Question"][0]["Name"], "example.com.", "{body}");
    assert_eq!(dns["Question"][0]["Qtype"], 1, "{body}");
    assert_eq!(dns["Answer"][0]["data"], "192.0.2.1", "{body}");
    assert_eq!(dns["Answer"][0]["name"], "example.com.", "{body}");
}

/// B-T4: clash DELETE /connections is
/// trafficManager.CloseAllConnections + network.ResetNetwork
/// (experimental/clashapi/connections.go
/// closeAllConnections), so it also force-rechecks urltest
/// groups (route/router.go ResetNetwork), not only closes
/// tracked connections.
#[tokio::test]
async fn clash_delete_connections_resets_network() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let echo = echo_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe = listener.local_addr().unwrap();
    let probes = Arc::new(AtomicUsize::new(0));
    {
        let probes = probes.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let probes = probes.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    probes.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
    }
    let json = format!(
        r#"{{
          "outbounds": [
            {{"type":"urltest","tag":"auto","outbounds":["direct"],
              "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h"}},
            {{"type":"direct","tag":"direct"}}
          ],
          "route": {{"final": "auto"}},
          "experimental": {{
            "clash_api": {{"external_controller": "127.0.0.1:0", "secret": "s3cret"}}
          }}
        }}"#,
        probe.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    engine.urltest_check("auto").await.unwrap();
    let baseline = probes.load(Ordering::SeqCst);
    assert!(baseline >= 1);

    // Tracked connection through the group.
    let target = singbox::Target {
        host: echo.ip().to_string(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let mut stream = engine.dial(&target).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    stream.read_exact(&mut got).await.unwrap();

    let (status, _) = http(api, "DELETE", "/connections", Some("s3cret"), None).await;
    assert_eq!(status, 204);
    assert!(
        stream.write_all(b"ping").await.is_err(),
        "DELETE /connections must close tracked connections"
    );
    // ResetNetwork force-rechecks despite the 1h interval.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while probes.load(Ordering::SeqCst) <= baseline {
        assert!(
            std::time::Instant::now() < deadline,
            "DELETE /connections did not ResetNetwork (no forced urltest recheck)"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    engine.close_tasks();
}

/// Same-engine restart: stop (close_tasks) must reset the
/// services_started latch and clash_api_addr, or the second
/// start skips start_services as idempotent and the clash
/// API listener never rebinds while the stale address is
/// still advertised.
#[tokio::test]
async fn clash_api_rebinds_on_same_engine_restart() {
    let json = r#"{
      "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 0}],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "experimental": {
        "clash_api": {"external_controller": "127.0.0.1:0", "secret": "s3cret"}
      }
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    let (status, _) = http(api, "GET", "/version", Some("s3cret"), None).await;
    assert_eq!(status, 200);

    engine.close_tasks();
    assert!(
        engine.wait_tasks(std::time::Duration::from_secs(2)).await,
        "tasks drain on stop"
    );
    assert_eq!(engine.clash_api_addr(), None, "addr cleared on stop");

    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api rebound");
    let (status, body) = http(api, "GET", "/version", Some("s3cret"), None).await;
    assert_eq!(status, 200, "{body}");
    engine.close_tasks();
}

/// Streaming websocket endpoints read the peer: a client
/// ping is answered with pong and a close frame ends the
/// stream (close echo + EOF) instead of the loop writing
/// into a dead socket until a write eventually fails.
#[tokio::test]
async fn clash_ws_traffic_answers_ping_and_close() {
    let json = r#"{
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "experimental": {
        "clash_api": {"external_controller": "127.0.0.1:0", "secret": "s3cret"}
      }
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");

    let mut stream = TcpStream::connect(api).await.unwrap();
    let req = format!(
        "GET /traffic?token=s3cret HTTP/1.1\r\nHost: {api}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    // Masked ping "hb" (mask 11 22 33 44), then masked close.
    let ping = [
        0x89u8,
        0x82,
        0x11,
        0x22,
        0x33,
        0x44,
        b'h' ^ 0x11,
        b'b' ^ 0x22,
    ];
    stream.write_all(&ping).await.unwrap();

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !raw.windows(4).any(|w| w == [0x8a, 2, b'h', b'b']) {
        assert!(std::time::Instant::now() < deadline, "no pong: {raw:?}");
        match tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut chunk)).await
        {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&chunk[..n]),
            other => panic!("stream ended before pong: {other:?} {raw:?}"),
        }
    }
    assert!(
        String::from_utf8_lossy(&raw).contains("101 Switching Protocols"),
        "{raw:?}"
    );

    let close = [
        0x88u8,
        0x82,
        0x11,
        0x22,
        0x33,
        0x44,
        0x03 ^ 0x11,
        0xe8 ^ 0x22,
    ];
    stream.write_all(&close).await.unwrap();
    // Close echo, then EOF: the handler task ends.
    let mut tail = Vec::new();
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut chunk)).await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => tail.extend_from_slice(&chunk[..n]),
            other => panic!("no EOF after close frame: {other:?} tail={tail:?}"),
        }
    }
    assert!(
        tail.windows(2).any(|w| w == [0x88, 0x00]),
        "close echo missing: {tail:?}"
    );
    engine.close_tasks();
}

#[tokio::test]
async fn batch108_requests_selection_and_modes() {
    let cfg = r#"{"outbounds":[{"type":"direct","tag":"d1"},{"type":"direct","tag":"d2"},
        {"type":"selector","tag":"sel","outbounds":["d1","d2"]}],
        "route":{"rules":[{"clash_mode":"Global","outbound":"d1"}],"final":"sel"},
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}}}"#;
    let engine = Engine::new(option::parse(cfg).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().unwrap();
    let (status, config) = http(api, "GET", "/configs", None, None).await;
    assert_eq!(status, 200);
    assert!(config.starts_with("{\"port\":0,\"socks-port\":0,"));
    assert!(config.ends_with("\"tun\":null}\n"));
    for (method, path, body) in [
        ("PATCH", "/configs", r#"{"mode":"Global","port":"bad"}"#),
        ("PATCH", "/configs", r#"{"mode":false}"#),
        ("PATCH", "/configs", r#"{"modes":[1]}"#),
        ("PATCH", "/configs", "[]"),
        ("PUT", "/proxies/sel", r#"{"name":7}"#),
    ] {
        let (status, text) = http(api, method, path, None, Some(body)).await;
        assert_eq!(
            (status, text.as_str()),
            (400, "{\"message\":\"Body invalid\"}\n")
        );
    }
    assert_eq!(engine.clash_mode(), "Rule");
    for (body, want) in [
        (r#"{"MODE":"global"}"#, "Global"),
        (r#"{"mode":"absent"}"#, "Global"),
        ("null", "Global"),
    ] {
        assert_eq!(
            http(api, "PATCH", "/configs", None, Some(body)).await.0,
            204
        );
        assert_eq!(engine.clash_mode(), want);
    }
    assert_eq!(
        http(api, "GET", "/providers/rules/missing", None, None)
            .await
            .0,
        404
    );
    assert_eq!(
        http(api, "POST", "/providers/rules", None, None).await.0,
        405
    );
    assert_eq!(
        http(api, "DELETE", "/connections/missing", None, None)
            .await
            .0,
        204
    );
    for (body, status) in [(r#"{"NAME":"d2"}"#, 204), (r#"{"name":"unknown"}"#, 400)] {
        assert_eq!(
            http(api, "PUT", "/proxies/sel", None, Some(body)).await.0,
            status
        );
    }
    let (_, body) = http(api, "GET", "/proxies/sel", None, None).await;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["now"],
        "d2"
    );
    assert!(!body.ends_with('\n'));
    assert_eq!(
        http(api, "GET", "/connections?interval=0", None, None)
            .await
            .0,
        200
    );
    let mut stream = TcpStream::connect(api).await.unwrap();
    stream.write_all(b"GET /connections?interval=0&interval=1 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
    let mut data = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read_to_end(&mut data),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(data.starts_with(b"HTTP/1.1 400 "));
    assert!(data.ends_with(b"{\"message\":\"Body invalid\"}\n"));
    engine.close_tasks();
    assert!(engine.wait_tasks(std::time::Duration::from_secs(3)).await);
}

#[tokio::test]
async fn batch108_ws_first_frames_and_peer_close() {
    let cfg = r#"{"outbounds":[{"type":"direct","tag":"d"}],
       "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}}}"#;
    let engine = Engine::new(option::parse(cfg).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().unwrap();
    for endpoint in ["connections", "memory", "traffic", "logs?level="] {
        let mut stream = TcpStream::connect(api).await.unwrap();
        let req=format!("GET /{endpoint} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: <websocket-placeholder!>\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
                assert!(head.len() < 8192);
            }
            assert!(head.starts_with(b"HTTP/1.1 101 "));
            if endpoint.starts_with("logs") {
                engine.logger().log(singbox::LogLevel::Info, "batch108");
            }
            assert_eq!(stream.read_u8().await.unwrap(), 0x81);
            let n = match stream.read_u8().await.unwrap() {
                126 => stream.read_u16().await.unwrap() as usize,
                127 => panic!("oversized first frame"),
                n => n as usize,
            };
            let mut line = vec![0; n];
            stream.read_exact(&mut line).await.unwrap();
            assert_eq!(line.last(), Some(&b'\n'));
            let obj: serde_json::Value = serde_json::from_slice(&line).unwrap();
            match endpoint {
                "memory" => assert_eq!(line, b"{\"inuse\":0,\"oslimit\":0}\n"),
                "traffic" => assert_eq!(line, b"{\"up\":0,\"down\":0}\n"),
                "connections" => {
                    assert!(obj["connections"].is_array());
                    assert!(obj["uploadTotal"].is_number());
                    assert!(obj["downloadTotal"].is_number());
                    assert!(obj["memory"].is_number());
                }
                _ => {
                    assert_eq!(obj["type"], "info");
                    assert!(obj["payload"].as_str().unwrap().contains("batch108"));
                }
            }
            stream
                .write_all(&[0x88, 0x82, 0, 0, 0, 0, 3, 233])
                .await
                .unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [0x88, 2, 3, 233]);
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        })
        .await
        .unwrap();
    }
    engine.close_tasks();
}
