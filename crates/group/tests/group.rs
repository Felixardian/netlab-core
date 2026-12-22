//! Group domain integration tests (Phase 3d): formerly
//! unit tests inside engine urltest.rs/provider.rs; they
//! drive a full engine, so they live here with a dev-only
//! engine dependency (same split as crates/dns/tests).

use engine::Engine;
use std::sync::atomic::{AtomicUsize, Ordering, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn engine_with(json: &str) -> Arc<Engine> {
    Engine::new(option::parse(json).unwrap())
}

#[test]
fn multiplex_enabled_matrix() {
    let engine = engine_with(
        r#"{"outbounds":[
        {"type":"direct","tag":"direct"},
        {"type":"anytls","tag":"anytls","server":"a.example","server_port":443,
         "password":"x","tls":{"enabled":true}},
        {"type":"hysteria","tag":"hy","server":"a.example","server_port":443,
         "up_mbps":10,"down_mbps":10,"tls":{"enabled":true}},
        {"type":"hysteria2","tag":"hy2","server":"a.example","server_port":443,
         "password":"x","tls":{"enabled":true}},
        {"type":"tuic","tag":"tuic","server":"a.example","server_port":443,
         "uuid":"00000000-0000-0000-0000-000000000001","password":"x",
         "tls":{"enabled":true}},
        {"type":"ssh","tag":"ssh","server":"a.example","server_port":22,"user":"u"},
        {"type":"naive","tag":"naive","server":"a.example","server_port":443,
         "username":"u","password":"x","tls":{"enabled":true}},
        {"type":"snell","tag":"snell-reuse","server":"a.example","server_port":443,
         "version":4,"psk":"x","reuse":true},
        {"type":"snell","tag":"snell-plain","server":"a.example","server_port":443,
         "version":4,"psk":"x"},
        {"type":"shadowsocks","tag":"ss-mux","server":"a.example","server_port":8388,
         "method":"aes-128-gcm","password":"x","multiplex":{"enabled":true}},
        {"type":"shadowsocks","tag":"ss-plain","server":"a.example","server_port":8388,
         "method":"aes-128-gcm","password":"x"},
        {"type":"vless","tag":"vless-ws","server":"a.example","server_port":443,
         "uuid":"00000000-0000-0000-0000-000000000001",
         "transport":{"type":"ws","path":"/x"}},
        {"type":"vless","tag":"vless-http","server":"a.example","server_port":443,
         "uuid":"00000000-0000-0000-0000-000000000001",
         "transport":{"type":"http","path":"/x"}},
        {"type":"vmess","tag":"vmess-grpc","server":"a.example","server_port":443,
         "uuid":"00000000-0000-0000-0000-000000000001",
         "transport":{"type":"grpc","service_name":"x"}},
        {"type":"trojan","tag":"trojan-mux","server":"a.example","server_port":443,
         "password":"x","tls":{"enabled":true},"multiplex":{"enabled":true}},
        {"type":"trojan","tag":"trojan-plain","server":"a.example","server_port":443,
         "password":"x","tls":{"enabled":true}},
        {"type":"shadowtls","tag":"shadowtls","server":"a.example","server_port":443,
         "version":3,"password":"x","tls":{"enabled":true}},
        {"type":"http","tag":"http-v1","server":"a.example","server_port":8080,
         "version":1,"tls":{"enabled":true}},
        {"type":"http","tag":"http-v2","server":"a.example","server_port":443,
         "version":2,"tls":{"enabled":true}},
        {"type":"http","tag":"http-v2-plain","server":"a.example","server_port":8080,
         "version":2},
        {"type":"http","tag":"http-auto","server":"a.example","server_port":443,
         "tls":{"enabled":true}},
        {"type":"http","tag":"http-path","server":"a.example","server_port":8080,
         "path":"/x","tls":{"enabled":true}}
    ]}"#,
    );
    for (tag, expected) in [
        ("direct", false),
        ("anytls", true),
        ("hy", true),
        ("hy2", true),
        ("tuic", true),
        ("ssh", true),
        ("naive", true),
        ("snell-reuse", true),
        ("snell-plain", false),
        ("ss-mux", true),
        ("ss-plain", false),
        ("vless-ws", false),
        ("vless-http", true),
        ("vmess-grpc", true),
        ("trojan-mux", true),
        ("trojan-plain", false),
        ("shadowtls", false),
        ("http-v1", false),
        ("http-v2", true),
        ("http-v2-plain", false),
        ("http-auto", true),
        ("http-path", false),
    ] {
        assert_eq!(
            group::member_multiplex_enabled(engine.group_manager(), tag, tag),
            expected,
            "{tag}"
        );
    }
    // Protocol buckets stay separate.
    assert_eq!(
        group::member_bucket(engine.group_manager(), "anytls"),
        "anytls"
    );
    assert_eq!(
        group::member_bucket(engine.group_manager(), "ss-plain"),
        "shadowsocks"
    );
    assert_eq!(
        group::member_bucket(engine.group_manager(), "direct"),
        "direct"
    );
}

#[tokio::test]
async fn checking_conflict_returns_empty_immediately() {
    let engine = engine_with(
        r#"{"outbounds":[
        {"type":"direct","tag":"direct"},
        {"type":"urltest","tag":"auto","outbounds":["direct"],
         "url":"http://127.0.0.1:1/"}
    ]}"#,
    );
    let state = engine.group_manager().urltest_state("auto").unwrap();
    state.checking_flag().store(true, Ordering::SeqCst);
    let started = Instant::now();
    let (snapshot, outcomes) = engine
        .group_manager()
        .urltest_run("auto", &state, true, None, None)
        .await
        .unwrap();
    assert!(snapshot.is_empty() && outcomes.is_empty());
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn force_false_skips_fresh_history() {
    let engine = engine_with(
        r#"{"outbounds":[
        {"type":"direct","tag":"direct"},
        {"type":"urltest","tag":"auto","outbounds":["direct"],
         "url":"http://127.0.0.1:1/","interval":"3m"}
    ]}"#,
    );
    engine
        .group_manager()
        .record_urltest_history("direct", Some(42));
    let state = engine.group_manager().urltest_state("auto").unwrap();
    let (snapshot, outcomes) = engine
        .group_manager()
        .urltest_run("auto", &state, false, None, None)
        .await
        .unwrap();
    assert_eq!(snapshot.get("direct"), Some(&42));
    assert_eq!(
        outcomes.get("direct"),
        Some(&group::ProbeOutcome::Skipped(Some(42)))
    );
}

#[tokio::test]
async fn group_delay_overall_deadline_cancels_without_deleting_history() {
    // Server accepts and never responds: 10 probes occupy
    // the batch, 2 queue; the 400ms overall deadline must
    // cancel all of them (queueing included) and keep
    // recorded history.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let mut outbounds = String::new();
    let mut members = String::new();
    for i in 0..12 {
        outbounds.push_str(&format!(r#"{{"type":"direct","tag":"d{i}"}},"#));
        members.push_str(&format!(r#""d{i}","#));
    }
    let json = format!(
        r#"{{"outbounds":[{outbounds}
        {{"type":"selector","tag":"group","outbounds":[{}]}}]}}"#,
        members.trim_end_matches(',')
    );
    let engine = engine_with(&json);
    for i in 0..12 {
        engine
            .group_manager()
            .record_urltest_history(&format!("d{i}"), Some(42));
    }
    let started = Instant::now();
    let delays = engine
        .group_delay_check(
            "group",
            &format!("http://127.0.0.1:{port}/"),
            Duration::from_millis(400),
        )
        .await
        .unwrap();
    assert!(delays.is_empty());
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "overall deadline not honored: {:?}",
        started.elapsed()
    );
    for i in 0..12 {
        assert_eq!(
            group::history_delay(engine.group_manager(), &format!("d{i}")),
            Some(42),
            "cancelled probe deleted history for d{i}"
        );
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Serve,
    Hang,
}

struct Server {
    addr: std::net::SocketAddr,
    requests: Arc<AtomicUsize>,
    mode: Arc<std::sync::Mutex<Mode>>,
    body: Arc<std::sync::Mutex<String>>,
}

async fn subscription_server(body: String) -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(std::sync::Mutex::new(Mode::Serve));
    let body = Arc::new(std::sync::Mutex::new(body));
    let (req, md, bd) = (requests.clone(), mode.clone(), body.clone());
    runtime::spawn_scoped(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let (req, md, bd) = (req.clone(), md.clone(), bd.clone());
            runtime::spawn_scoped(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                req.fetch_add(1, AtomicOrdering::SeqCst);
                if *md.lock().unwrap() == Mode::Hang {
                    std::future::pending::<()>().await;
                }
                let body = bd.lock().unwrap().clone();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    Server {
        addr,
        requests,
        mode,
        body,
    }
}

fn subscription(tag: &str) -> String {
    format!(
        r#"{{"outbounds":[{{"type":"socks","tag":"{tag}","server":"127.0.0.1","server_port":9}}]}}"#
    )
}

fn remote_engine(server: &Server, cache_path: &std::path::Path) -> Arc<Engine> {
    let json = format!(
        r#"{{
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "providers": [{{"type":"remote","tag":"p",
                          "url":"http://{}/sub",
                          "path":{},
                          "update_interval":"-1s",
                          "health_check":{{"enabled":false}},
                          "download_detour":"direct"}}],
          "route": {{"final":"direct"}}
        }}"#,
        server.addr,
        serde_json::to_string(&cache_path.to_string_lossy()).unwrap()
    );
    Engine::new(option::parse(&json).unwrap())
}

fn temp_cache(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "singbox-rust-provider-cancel-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

async fn wait_requests(server: &Server, at_least: usize) {
    for _ in 0..200 {
        if server.requests.load(AtomicOrdering::SeqCst) >= at_least {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "expected {at_least} requests, saw {}",
        server.requests.load(AtomicOrdering::SeqCst)
    );
}

/// close_providers cancels a stalled fetch immediately
/// (not after the 60s bound), keeps nodes/cache, and a
/// restart installs a fresh generation that fetches again.
#[tokio::test]
async fn close_cancels_inflight_fetch_and_restart_recovers() {
    let server = subscription_server(subscription("node")).await;
    let cache_path = temp_cache("cancel.txt");
    let engine = remote_engine(&server, &cache_path);
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    let cache_before = std::fs::read_to_string(&cache_path).unwrap();

    *server.mode.lock().unwrap() = Mode::Hang;
    *server.body.lock().unwrap() = subscription("other");
    let before = server.requests.load(AtomicOrdering::SeqCst);
    let refreshing = {
        let engine = engine.clone();
        runtime::spawn_scoped(async move { engine.refresh_provider("p").await })
    };
    wait_requests(&server, before + 1).await;
    engine.close_providers();
    let result = tokio::time::timeout(Duration::from_secs(2), refreshing)
        .await
        .expect("cancelled fetch must return promptly, not wait out the bound")
        .unwrap();
    let error = result.unwrap_err().to_string();
    assert!(error.contains("cancelled"), "{error}");
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    assert_eq!(std::fs::read_to_string(&cache_path).unwrap(), cache_before);

    // Restart: fresh generation, manual update works again.
    *server.mode.lock().unwrap() = Mode::Serve;
    engine.start_providers().await.unwrap();
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/other"]);
    engine.close_providers();
    let _ = std::fs::remove_file(&cache_path);
}

/// A fetch whose response lands after cancellation applies
/// nothing and writes no cache (old engine must not
/// overwrite the new engine's cache on reload).
#[tokio::test]
async fn cancelled_fetch_writes_no_cache() {
    let server = subscription_server(subscription("node")).await;
    let cache_path = temp_cache("guard.txt");
    let engine = remote_engine(&server, &cache_path);
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    let cache_before = std::fs::read_to_string(&cache_path).unwrap();

    *server.body.lock().unwrap() = subscription("stale");
    let cancel = group::ProviderCancel::new();
    cancel.cancel();
    let url = format!("http://{}/sub", server.addr);
    let error = engine
        .group_manager()
        .fetch_remote_inner(
            "p",
            &url,
            Some(cache_path.to_str().unwrap()),
            None,
            None,
            None,
            &option::ProviderOverrides::default(),
            Some("direct"),
            &None,
            &cancel,
            false,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("cancelled"), "{error}");
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    assert_eq!(std::fs::read_to_string(&cache_path).unwrap(), cache_before);
    engine.close_providers();
    let _ = std::fs::remove_file(&cache_path);
}

/// Successful manual update resets the update ticker: the
/// next automatic fetch is a full interval after the
/// manual one. close_providers ends the loop.
#[tokio::test]
async fn manual_update_resets_ticker() {
    let server = subscription_server(subscription("node")).await;
    let cache_path = temp_cache("ticker.txt");
    let engine = remote_engine(&server, &cache_path);
    engine.start_providers().await.unwrap();
    server.requests.store(0, AtomicOrdering::SeqCst);

    engine
        .group_manager()
        .spawn_remote_update_loop("p".to_string(), Duration::from_millis(600));
    tokio::time::sleep(Duration::from_millis(300)).await;
    engine.refresh_provider("p").await.unwrap();
    assert_eq!(server.requests.load(AtomicOrdering::SeqCst), 1);
    // Past the original 600ms tick, before the reset tick
    // (manual + 600ms): no automatic fetch yet.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        server.requests.load(AtomicOrdering::SeqCst),
        1,
        "ticker was not reset by the manual update"
    );
    // The reset tick fires a full interval after manual.
    wait_requests(&server, 2).await;

    engine.close_providers();
    let settled = server.requests.load(AtomicOrdering::SeqCst);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        server.requests.load(AtomicOrdering::SeqCst),
        settled,
        "update loop kept fetching after close"
    );
    let _ = std::fs::remove_file(&cache_path);
}
