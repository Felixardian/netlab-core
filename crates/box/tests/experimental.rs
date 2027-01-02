//! Stage-2 experimental alignment (E1-E15): cache_file bbolt
//! behavior, clash_api official shapes/routes, observability,
//! debug listen server, mode list ordering, unified delay.
//! Reference: experimental/{cachefile,clashapi,observability},
//! debug_http.go, common/urltest.

use singbox::Engine;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("singbox-rust-exp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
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
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    }) {
                        if text.len() - (pos + 4) >= len {
                            break;
                        }
                    }
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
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

#[tokio::test]
async fn mode_list_official_ordering() {
    // clashmode.CalculateModeList: custom modes alphabetical,
    // Rule/Global/Direct last in that order, exact-case dedup.
    let config = r#"{
      "log": {"disabled": true},
      "dns": {"servers": [{"type": "local", "tag": "local"}],
              "rules": [{"clash_mode": "Zebra", "server": "local"}]},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"rules": [
        {"clash_mode": "Direct", "action": "route", "outbound": "direct"},
        {"clash_mode": "alpha", "action": "route", "outbound": "direct"},
        {"clash_mode": "Global", "action": "route", "outbound": "direct"},
        {"clash_mode": "alpha", "action": "route", "outbound": "direct"}
      ], "final": "direct"},
      "experimental": {"clash_api": {"default_mode": "Rule"}}
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    assert_eq!(
        engine.clash_mode_list(),
        vec!["Rule", "Zebra", "alpha", "Global", "Direct"]
    );
}

#[tokio::test]
async fn clash_api_official_shapes_and_routes() {
    let config = r#"{
      "log": {"disabled": true},
      "dns": {"servers": [{"type": "local", "tag": "local"}],
              "rules": [{"domain_suffix": "example.com", "server": "local"}]},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"rules": [
        {"domain_suffix": ["a.com", "b.com"], "action": "route", "outbound": "direct"},
        {"action": "reject", "method": "drop"}
      ], "final": "direct"},
      "experimental": {
        "clash_api": {"external_controller": "127.0.0.1:0"},
        "observability": {"enabled": true, "recent_connections": 10}
      }
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");

    let (status, body) = http(api, "GET", "/configs", None).await;
    assert_eq!(status, 200);
    let configs: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(configs["allow-lan"], true);
    assert_eq!(configs["mixed-port"], 0);
    assert!(configs["tun"].is_null());
    assert_eq!(configs["mode-list"], configs["modes"]);
    assert!(configs.get("authentication").is_none());

    let (status, body) = http(api, "GET", "/rules", None).await;
    assert_eq!(status, 200);
    let rules: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rules = rules["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0]["type"], "default");
    assert_eq!(rules[0]["payload"], "domain_suffix=example.com");
    assert_eq!(rules[1]["payload"], "domain_suffix=[a.com b.com]");
    assert_eq!(rules[1]["proxy"], "route(direct)");
    assert_eq!(rules[2]["proxy"], "reject(drop)");
    assert!(rules[0].get("size").is_none());
    assert!(rules[0].get("disabled").is_none());

    // Official stub/utility routes.
    assert_eq!(http(api, "POST", "/cache/dns/flush", None).await.0, 204);
    assert_eq!(http(api, "POST", "/script", Some("{}")).await.0, 400);
    assert_eq!(http(api, "PATCH", "/script", Some("{}")).await.0, 204);
    assert_eq!(http(api, "GET", "/profile/tracing", None).await.0, 404);
    assert_eq!(http(api, "POST", "/upgrade/ui", None).await.0, 404);
    assert_eq!(http(api, "GET", "/gc", None).await.0, 404);

    // Observability endpoints.
    let (status, body) = http(api, "GET", "/observability/v1/capabilities", None).await;
    assert_eq!(status, 200, "{body}");
    let caps: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(caps["apiVersion"], 1);
    assert_eq!(caps["recentLimit"], 10);
    assert_eq!(caps["exposeSensitive"], false);

    let (status, body) = http(api, "GET", "/observability/v1/status", None).await;
    assert_eq!(status, 200, "{body}");
    let status_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status_json["recentConnectionLimit"], 10);

    let (status, body) = http(api, "GET", "/observability/v1/metrics", None).await;
    assert_eq!(status, 200);
    assert!(body.contains("singbox_build_info"), "{body}");
    assert!(body.contains("singbox_observability_http_requests_total"));

    let (status, body) = http(
        api,
        "GET",
        "/observability/v1/connections/active?limit=9999",
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("limit must be between 1 and 500"), "{body}");

    let (status, body) = http(api, "GET", "/observability/v1/top?dimension=domain", None).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("sensitive dimensions are disabled"), "{body}");

    let (status, _) = http(api, "POST", "/observability/v1/status", None).await;
    assert_eq!(status, 405);
}

#[tokio::test]
async fn observability_not_mounted_when_disabled() {
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "experimental": {"clash_api": {"external_controller": "127.0.0.1:0"}}
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_inbounds().await.unwrap();
    let api = engine.clash_api_addr().expect("clash api bound");
    assert_eq!(
        http(api, "GET", "/observability/v1/status", None).await.0,
        404
    );
}

#[tokio::test]
async fn debug_listen_server_and_oom_killer_rejection() {
    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "experimental": {"debug": {"listen": "127.0.0.1:0", "gc_percent": 50}}
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    engine.start_services().await.unwrap();
    let addr = engine.service_addr("debug").expect("debug bound");
    let (status, body) = http(addr, "GET", "/debug/memory", None).await;
    assert_eq!(status, 200, "{body}");
    let memory: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(memory["rss"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(http(addr, "GET", "/debug/gc", None).await.0, 204);
    assert_eq!(http(addr, "GET", "/debug/pprof/", None).await.0, 200);
    assert_eq!(http(addr, "GET", "/debug/pprof/cmdline", None).await.0, 200);
    // E13 approximation: heap answers a pprof profile built
    // from process figures (comment states it is not Go
    // heap data); CPU profile stays explicitly 501.
    assert_eq!(http(addr, "GET", "/debug/pprof/heap", None).await.0, 200);
    assert_eq!(http(addr, "GET", "/debug/pprof/profile", None).await.0, 501);

    let config = r#"{
      "log": {"disabled": true},
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "experimental": {"debug": {"oom_killer": true}}
    }"#;
    let engine = Engine::new(option::parse(config).unwrap());
    let err = engine.start_services().await.unwrap_err().to_string();
    assert!(
        err.contains("legacy oom_killer in debug options is removed"),
        "{err}"
    );
}

#[tokio::test]
async fn cache_file_corrupt_resets_and_buffer_size_accepted() {
    let dir = temp_dir("corrupt");
    let cache_path = dir.join("cache.db");
    std::fs::write(&cache_path, b"not a bbolt database at all").unwrap();
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [{{"type": "direct", "tag": "direct"}}],
          "experimental": {{
            "cache_file": {{"enabled": true, "path": "{}", "buffer_size": "64KB",
                            "store_dns": true, "store_rdrc": true, "rdrc_timeout": "1h"}}
          }}
        }}"#,
        cache_path.display()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    // Reset wrote a fresh bbolt file (meta page magic).
    let bytes = std::fs::read(&cache_path).unwrap();
    assert!(bytes.len() >= 8192, "{}", bytes.len());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn urltest_unified_delay_second_head() {
    // Probe target counting HEAD requests per connection.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe = listener.local_addr().unwrap();
    let heads = Arc::new(AtomicUsize::new(0));
    {
        let heads = heads.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let heads = heads.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                while let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    buf.drain(..pos + 4);
                                    heads.fetch_add(1, Ordering::SeqCst);
                                    let _ = stream
                                        .write_all(
                                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                });
            }
        });
    }
    let config = format!(
        r#"{{
          "log": {{"disabled": true}},
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "urltest", "tag": "auto", "outbounds": ["direct"],
              "url": "http://{probe}/generate_204"}}
          ],
          "route": {{"final": "auto"}},
          "experimental": {{"urltest_unified_delay": true}}
        }}"#
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    // D05: startup probing already HEADed during start; count only the
    // explicit check below.
    let before = heads.load(Ordering::SeqCst);
    let delays = engine.urltest_check("auto").await.unwrap();
    assert!(delays.values().any(|d| *d > 0), "{delays:?}");
    assert_eq!(
        heads.load(Ordering::SeqCst) - before,
        2,
        "unified delay must HEAD twice"
    );
}
