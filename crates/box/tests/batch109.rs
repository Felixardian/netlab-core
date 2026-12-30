//! Synthetic data only. No platform device, subscription or external DNS.
use singbox::Engine;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

fn path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "batch109-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("cache.db")
}

fn cached(path: &std::path::Path, id: &str) -> Arc<Engine> {
    let config = serde_json::json!({
        "dns":{"servers":[{"type":"local","tag":"sys"},{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15","inet6_range":"fc00::/18"}],"rules":[{"domain_suffix":"invalid","server":"fake"}],"final":"sys"},
        "outbounds":[{"type":"direct","tag":"alpha"},{"type":"block","tag":"beta"},
            {"type":"selector","tag":"sel","outbounds":["alpha","beta"]}],
        "route":{"default_domain_resolver":"sys","rules":[{"clash_mode":"Global","action":"route","outbound":"beta"}],"final":"sel"},
        "experimental":{"cache_file":{"enabled":true,"store_fakeip":true,"path":path,"cache_id":id},
            "clash_api":{"default_mode":"Rule"}}
    });
    Engine::new(option::parse(&config.to_string()).unwrap())
}

async fn stop(engine: &Arc<Engine>) {
    engine.close_providers();
    engine.close_rule_sets();
    engine.close_ntp();
    engine.close_tasks();
    assert!(engine.wait_tasks(Duration::from_secs(3)).await);
}

#[tokio::test]
async fn batch109_engine_bind_error_unwinds_early_listeners() {
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let config = serde_json::json!({
        "inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":port}],
        "outbounds":[{"type":"direct","tag":"local"}],
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}}
    });
    let engine = Engine::new(option::parse(&config.to_string()).unwrap());
    assert!(engine.start_inbounds().await.is_err());
    assert_eq!(
        engine.clash_api_addr(),
        None,
        "failed start kept control listener"
    );
    assert_eq!(engine.task_count(), 0);
    drop(busy);
    let listen = engine.start_inbounds().await.unwrap();
    assert_eq!(listen["in"].port(), port);
    assert!(engine.clash_api_addr().is_some());
    stop(&engine).await;
    let _rebound = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
}

#[tokio::test]
async fn batch109_live_cache_must_not_cross_namespace() {
    let file = path("live");
    let first = cached(&file, "one");
    first.start_services().await.unwrap();
    first.select("sel", "beta").unwrap();
    first.set_clash_mode("Global");
    let other = cached(&file, "two");
    let result = other.start_services().await;
    assert!(
        result.is_err(),
        "live cache silently reused another cache_id"
    );
    assert!(other.selections().is_empty());
    assert_eq!(other.clash_mode(), "Rule");
    stop(&first).await;
    other.start_services().await.unwrap();
    assert_eq!(other.clash_mode(), "Rule");
    assert!(other.selections().is_empty());
    stop(&other).await;
}

#[tokio::test]
async fn batch109_stopped_engine_releases_cache_with_retained_arc() {
    let file = path("stopped");
    let first = cached(&file, "one");
    first.start_inbounds().await.unwrap();
    first.set_clash_mode("Global");
    first.select("sel", "beta").unwrap();
    stop(&first).await;
    let second = cached(&file, "two");
    second.start_inbounds().await.unwrap();
    assert_eq!(
        second.clash_mode(),
        "Rule",
        "old namespace remained resident"
    );
    assert!(second.selections().is_empty());
    stop(&second).await;
    let third = cached(&file, "one");
    third.start_inbounds().await.unwrap();
    assert_eq!(third.clash_mode(), "Global");
    assert_eq!(third.selections()["sel"], "beta");
    stop(&third).await;
    drop((first, second));
}

#[tokio::test]
async fn batch109_same_selector_does_not_notify_or_persist() {
    let file = path("same");
    let first = cached(&file, "same");
    first.start_services().await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    first.set_select_hook(Some(Arc::new(move |_, _| {
        count.fetch_add(1, Ordering::SeqCst);
    })));
    first.select("sel", "alpha").unwrap();
    stop(&first).await;
    let next = cached(&file, "same");
    next.start_services().await.unwrap();
    assert!(
        next.selections().is_empty(),
        "reselecting default wrote cache"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    next.select("sel", "beta").unwrap();
    stop(&next).await;
}

#[tokio::test]
async fn batch109_dual_stack_fakeip_restore_counts_and_path() {
    let file = path("fakeip");
    let first = cached(&file, "dual");
    first.start_services().await.unwrap();
    let mut mappings = Vec::new();
    for i in 0..8 {
        for ty in [1, 28] {
            let q = singbox::dns::Message::query(i, &format!("sample-{i}.invalid"), ty);
            let ip = first.dns_exchange(&q, "").await.unwrap().answers[0]
                .ip()
                .unwrap();
            assert_eq!(ip.is_ipv4(), ty == 1);
            mappings.push((q, ip));
        }
    }
    stop(&first).await;
    drop(first);
    let next = cached(&file, "dual");
    next.logger().set_observable(true);
    next.start_services().await.unwrap();
    let log = next
        .logger()
        .entries()
        .into_iter()
        .find(|entry| entry.message.contains("fakeip: restored"))
        .unwrap();
    assert!(
        log.message.contains("restored 16 mappings"),
        "{}",
        log.message
    );
    assert!(log.message.contains(&file.display().to_string()));
    eprintln!(
        "{} bytes={}",
        log.message,
        std::fs::metadata(&file).unwrap().len()
    );
    assert_eq!(
        mappings
            .iter()
            .map(|(_, ip)| ip)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        16
    );
    for (index, (q, ip)) in mappings.into_iter().enumerate() {
        let restored = next.dns_exchange(&q, "").await.unwrap().answers[0]
            .ip()
            .unwrap();
        eprintln!(
            "FAKEIP sample-{}.invalid {} {} {} equal={}",
            index / 2,
            if ip.is_ipv4() { "A" } else { "AAAA" },
            ip,
            restored,
            ip == restored
        );
        assert_eq!(restored, ip);
        assert_eq!(
            next.dns_exchange(&q, "").await.unwrap().answers[0].ip(),
            Some(ip)
        );
    }
    stop(&next).await;
}

#[tokio::test]
async fn batch109_rule_set_changed_url_invalidates_path_before_read() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let db = path("rules");
    let data = db.with_extension("json");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for expected in ["old", "new"] {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut buf = [0; 2048];
            let n = client.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with(&format!("GET /{expected} ")));
            assert!(!req.to_ascii_lowercase().contains("if-none-match"));
            let body = if expected == "old" {
                r#"{"version":3,"rules":[{"domain":"old.invalid"}]}"#
            } else {
                r#"{"version":3,"rules":[{"domain":"new.invalid"},{"domain":"next.invalid"}]}"#
            };
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nETag: \"{}\"\r\n\r\n{}",body.len(),expected,body);
            client.write_all(response.as_bytes()).await.unwrap();
        }
    });
    for (suffix, count) in [("old", 1), ("old", 1), ("new", 2)] {
        let config = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"local"}],
            "route":{"rule_set":[{"type":"remote","tag":"set","format":"source","path":data,
                "url":format!("http://{addr}/{suffix}"),"update_interval":"10d"}],
                "rules":[{"rule_set":"set","outbound":"local"}],"final":"local"},
            "experimental":{"cache_file":{"enabled":true,"path":db}}
        });
        let engine = Engine::new(option::parse(&config.to_string()).unwrap());
        engine.start_inbounds().await.unwrap();
        assert!(engine.rule_set_loaded("set"));
        let actual = engine.rule_set_rule_count("set");
        eprintln!("source={suffix} rules={actual}");
        stop(&engine).await;
        assert_eq!(
            actual, count,
            "rule-set from a different URL survived startup"
        );
    }
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn batch109_selector_restored_member_precedes_missing_static_default() {
    let file = path("default");
    let first = cached(&file, "same");
    first.start_services().await.unwrap();
    first.select("sel", "beta").unwrap();
    stop(&first).await;
    let config = |id| {
        serde_json::json!({
        "outbounds":[{"type":"direct","tag":"alpha"},{"type":"block","tag":"beta"},
            {"type":"selector","tag":"sel","outbounds":["alpha","beta"],"default":"gone"}],
        "route":{"final":"sel"},
        "experimental":{"cache_file":{"enabled":true,"store_fakeip":true,"path":file,"cache_id":id}}
    }).to_string()
    };
    let restored = Engine::new(option::parse(&config("same")).unwrap());
    restored.start_inbounds().await.unwrap();
    assert_eq!(restored.selections()["sel"], "beta");
    stop(&restored).await;
    let missing = Engine::new(option::parse(&config("other")).unwrap());
    let err = missing.start_inbounds().await.unwrap_err();
    assert!(
        err.to_string().contains("default outbound not found: gone"),
        "{err}"
    );
}

#[tokio::test]
async fn batch109_provider_return_reclaims_preference_until_user_changes() {
    let file = path("provider").with_extension("json");
    let write = |both| {
        let mut nodes = vec![
            serde_json::json!({"type":"socks","tag":"fallback","server":"127.0.0.1","server_port":1080}),
        ];
        if both {
            nodes.push(serde_json::json!({"type":"socks","tag":"preferred","server":"127.0.0.1","server_port":1080}));
        }
        std::fs::write(&file, serde_json::json!({"outbounds": nodes}).to_string()).unwrap();
    };
    write(true);
    let config = serde_json::json!({
        "outbounds":[{"type":"selector","tag":"sel","providers":["p"],"default":"p/fallback"}],
        "providers":[{"type":"local","tag":"p","path":file}],
        "route":{"final":"sel"}
    });
    let engine = Engine::new(option::parse(&config.to_string()).unwrap());
    engine.start_inbounds().await.unwrap();
    engine.select("sel", "p/preferred").unwrap();
    for change in [false, true] {
        write(false);
        engine.refresh_provider("p").await.unwrap();
        assert!(!engine.selections().values().any(|v| v == "p/preferred"));
        if change {
            engine.select("sel", "p/fallback").unwrap();
        }
        write(true);
        engine.refresh_provider("p").await.unwrap();
        assert_eq!(
            engine.group_manager().real_tag("sel"),
            if change { "p/fallback" } else { "p/preferred" }
        );
    }
    stop(&engine).await;
}

#[tokio::test]
async fn batch109_engine_duplicate_does_not_rebind_or_tear_down_live_scope() {
    let engine = Engine::new(
        option::parse(
            r#"{
        "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":0,"tag":"in"}],
        "outbounds":[{"type":"direct","tag":"local"}]
    }"#,
        )
        .unwrap(),
    );
    let addr = engine.start_inbounds().await.unwrap()["in"];
    let again = engine.start_inbounds().await;
    let live = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok();
    stop(&engine).await;
    assert!(
        again.is_err(),
        "second start created another listener in a live generation"
    );
    assert!(live, "duplicate start tore down the first listener");
    let _port = std::net::TcpListener::bind(addr).unwrap();
}

#[tokio::test]
async fn batch109_switch_drops_cached_and_inflight_owner() {
    use adapter::DialContext;
    let engine = Engine::new(
        option::parse(
            r#"{
        "dns":{"servers":[{"type":"hosts","tag":"local","predefined":{
            "a.invalid":"192.0.2.1","b.invalid":"192.0.2.2","c.invalid":"192.0.2.3"
        }}],"rules":[{"domain_suffix":"invalid","server":"local"}],"final":"local"},
        "route":{"find_process":true,"final":"direct"},
        "outbounds":[{"type":"direct","tag":"direct"}]
    }"#,
        )
        .unwrap(),
    );
    engine.set_platform_host(true);
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let weak = Arc::downgrade(&engine);
    engine.set_owner_finder(Some(Arc::new(move |_, _, _, _, _| {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            // A host reply races Wi-Fi -> cellular. It must never refill
            // the cache emptied by reset_network during this lookup.
            weak.upgrade().unwrap().reset_network();
        }
        None
    })));
    let flow = common::Target {
        host: "192.0.2.53".into(),
        port: 53,
        network: "udp".into(),
        inbound: "test".into(),
        meta: common::TargetMeta {
            source_ip: Some("127.0.0.1".parse().unwrap()),
            source_port: Some(42123),
            protocol: Some("dns".into()),
            ..Default::default()
        },
    };
    for (i, name) in ["a.invalid", "b.invalid", "c.invalid"]
        .into_iter()
        .enumerate()
    {
        if i == 2 {
            engine.reset_network();
        }
        let wire = singbox::dns::Message::query(1, name, 1).encode();
        let bytes = engine.dns_exchange_for_flow(&wire, &flow).await.unwrap();
        assert_eq!(
            singbox::dns::Message::decode(&bytes).unwrap().answers.len(),
            1
        );
        eprintln!("lookup {} calls={}", i + 1, calls.load(Ordering::SeqCst));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            i + 1,
            "owner retained across network generation"
        );
    }
}

const PROVIDER_URL: &str = "http://127.0.0.1:1/fixture";
const PENDING: &str = "\0pending:p";
fn candidate(tag: &str) -> String {
    format!("# sing-box-provider-raw: v1\n{{\"outbounds\":[{{\"tag\":\"{tag}\",\"type\":\"socks\",\"server\":\"127.0.0.1\",\"server_port\":1080}}]}}")
}
fn envelope(tag: &str, url: &str, payload: &str) -> String {
    let digest = |s: &str| {
        common::sha256_hash(s.as_bytes())
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>()
    };
    format!(
        "# sing-box-provider-pending: v1 {} {}\n{payload}",
        digest(tag),
        digest(url)
    )
}
fn provider_config(
    file: Option<&std::path::Path>,
    db: Option<&std::path::Path>,
    busy: Option<u16>,
    url: &str,
) -> Arc<Engine> {
    let mut config = serde_json::json!({
        "outbounds":[{"type":"direct","tag":"local"}],
        "providers":[{"type":"remote","tag":"p","url":url,"update_interval":"-1s","download_detour":"local","health_check":{"enabled":false}}],
        "route":{"final":"local"}
    });
    if let Some(p) = file {
        config["providers"][0]["path"] = serde_json::json!(p);
    }
    if let Some(p) = db {
        config["experimental"] = serde_json::json!({"cache_file":{"enabled":true,"path":p}});
    }
    if let Some(port) = busy {
        config["inbounds"] = serde_json::json!([{"type":"mixed","tag":"busy","listen":"127.0.0.1","listen_port":port}]);
    }
    Engine::new(option::parse(&config.to_string()).unwrap())
}

#[tokio::test]
async fn batch109_pending_path_precedes_good_and_waits_for_last_stage() {
    let file = path("stage").with_extension("cache");
    let pending = file.with_extension("cache.pending");
    let good = candidate("good");
    std::fs::write(&file, &good).unwrap();
    std::fs::write(&pending, envelope("p", PROVIDER_URL, &candidate("next"))).unwrap();
    let engine = provider_config(Some(&file), None, None, PROVIDER_URL);
    engine.start_services().await.unwrap();
    engine.start_providers().await.unwrap();
    eprintln!(
        "stage nodes={:?} old_unchanged={} pending={}",
        engine.provider_nodes("p"),
        std::fs::read_to_string(&file).unwrap() == good,
        pending.exists()
    );
    assert_eq!(engine.provider_nodes("p"), ["p/next"]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), good);
    assert!(pending.exists());
    engine.start_inbounds().await.unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), candidate("next"));
    assert!(!pending.exists());
    stop(&engine).await;
}

#[tokio::test]
async fn batch109_pending_late_failure_discards_and_retries_good() {
    let file = path("rollback").with_extension("cache");
    let pending = file.with_extension("cache.pending");
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let good = candidate("good");
    std::fs::write(&file, &good).unwrap();
    std::fs::write(&pending, envelope("p", PROVIDER_URL, &candidate("next"))).unwrap();
    let engine = provider_config(
        Some(&file),
        None,
        Some(busy.local_addr().unwrap().port()),
        PROVIDER_URL,
    );
    assert!(engine.start_inbounds().await.is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), good);
    eprintln!("late failure pending={}", pending.exists());
    assert!(!pending.exists());
    drop(busy);
    engine.start_inbounds().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/good"]);
    stop(&engine).await;
}

fn saved(content: &str, etag: &str, path: bool) -> adapter::SavedBinary {
    adapter::SavedBinary {
        url_hash: common::sha256_hash(PROVIDER_URL.as_bytes()).to_vec(),
        content: if path {
            Vec::new()
        } else {
            content.as_bytes().to_vec()
        },
        hash: if path {
            common::md5_hash(content.as_bytes())
        } else {
            [0; 16]
        },
        last_updated_unix: 12345,
        last_etag: etag.into(),
    }
}

#[tokio::test]
async fn batch109_pending_database_commit_preserves_metadata() {
    let db = path("db");
    let engine = provider_config(None, Some(&db), None, PROVIDER_URL);
    engine.start_services().await.unwrap();
    let cache = engine.service_manager().cache_file().unwrap();
    cache.save_subscription("p", &saved(&candidate("old"), "old", false));
    cache.save_subscription(PENDING, &saved(&candidate("db"), "new", false));
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/db"]);
    assert_eq!(cache.load_subscription("p").unwrap().last_etag, "old");
    engine.start_inbounds().await.unwrap();
    let result = cache.load_subscription("p").unwrap();
    assert_eq!(result.content, candidate("db").as_bytes());
    assert_eq!(result.last_etag, "new");
    assert_eq!(result.last_updated_unix, 12345);
    assert!(cache
        .load_subscription(PENDING)
        .is_none_or(|v| v.content.is_empty()));
    drop(cache);
    stop(&engine).await;
    drop(engine);
    let reopened = provider_config(None, Some(&db), None, PROVIDER_URL);
    reopened.start_inbounds().await.unwrap();
    assert_eq!(reopened.provider_nodes("p"), ["p/db"]);
    stop(&reopened).await;
}

#[tokio::test]
async fn batch109_pending_foreign_must_survive() {
    let file = path("foreign").with_extension("cache");
    let pending = file.with_extension("cache.pending");
    let other = envelope("other", PROVIDER_URL, &candidate("foreign"));
    std::fs::write(&file, candidate("good")).unwrap();
    std::fs::write(&pending, &other).unwrap();
    let engine = provider_config(Some(&file), None, None, PROVIDER_URL);
    engine.start_inbounds().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/good"]);
    assert_eq!(std::fs::read_to_string(pending).unwrap(), other);
    stop(&engine).await;
}

#[tokio::test]
async fn batch109_pending_invalid_owned_candidates_fall_back() {
    for case in ["url", "hash", "orphan", "invalid", "partial"] {
        let db = path("reject");
        let file = db.with_extension("cache");
        let pending = file.with_extension("cache.pending");
        let engine = provider_config(Some(&file), Some(&db), None, PROVIDER_URL);
        engine.start_services().await.unwrap();
        let cache = engine.service_manager().cache_file().unwrap();
        let good = candidate("good");
        std::fs::write(&file, &good).unwrap();
        cache.save_subscription("p", &saved(&good, "old", true));
        let raw=match case {
            "invalid"=>"{}".to_string(),
            "partial"=>r#"{"outbounds":[{"type":"socks","tag":"stray","server":"127.0.0.1","server_port":1080},{"type":"invalid"}]}"#.to_string(),
            _=>candidate("next")
        };
        let enc = envelope(
            "p",
            if case == "url" {
                "changed"
            } else {
                PROVIDER_URL
            },
            &raw,
        );
        std::fs::write(&pending, &enc).unwrap();
        if case != "orphan" {
            cache.save_subscription(
                PENDING,
                &saved(if case == "hash" { "other" } else { &enc }, "new", true),
            );
        }
        engine.start_inbounds().await.unwrap();
        eprintln!(
            "invalid={case} nodes={:?} pending={}",
            engine.provider_nodes("p"),
            pending.exists()
        );
        assert_eq!(engine.provider_nodes("p"), ["p/good"], "{case}");
        assert!(!pending.exists(), "{case}");
        assert!(cache
            .load_subscription(PENDING)
            .is_none_or(|v| v.url_hash.is_empty()));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), good);
        stop(&engine).await;
    }
}

#[tokio::test]
async fn batch109_pending_new_generation_cannot_be_overwritten_or_deleted() {
    for fail in [false, true] {
        let file = path("race").with_extension("cache");
        let pending = file.with_extension("cache.pending");
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let good = candidate("good");
        let newest = envelope("p", PROVIDER_URL, &candidate("latest"));
        std::fs::write(&file, &good).unwrap();
        std::fs::write(&pending, envelope("p", PROVIDER_URL, &candidate("older"))).unwrap();
        let engine = provider_config(
            Some(&file),
            None,
            fail.then(|| busy.local_addr().unwrap().port()),
            PROVIDER_URL,
        );
        engine.start_services().await.unwrap();
        engine.start_providers().await.unwrap();
        assert_eq!(engine.provider_nodes("p"), ["p/older"]);
        std::fs::write(&pending, &newest).unwrap();
        assert_eq!(engine.start_inbounds().await.is_err(), fail);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), good);
        assert_eq!(std::fs::read_to_string(&pending).unwrap(), newest);
        stop(&engine).await;
    }
}

#[tokio::test]
async fn batch109_pending_restart_required_writes_candidate_without_hot_swap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let db = path("stage-update");
    let file = db.with_extension("cache");
    let pending = file.with_extension("cache.pending");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/fixture", listener.local_addr().unwrap());
    let body = |name: &str| {
        serde_json::json!({"endpoints":[{"type":"tailscale","tag":name,"hostname":name,"state_directory":db.with_extension("state")}]}).to_string()
    };
    let old = body("old");
    let updated = body("next");
    let response = updated.clone();
    let peer = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        assert!(s.read(&mut [0u8; 2048]).await.unwrap() > 0);
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: rev2\r\nConnection: close\r\n\r\n{response}",response.len()).as_bytes()).await.unwrap();
    });
    std::fs::write(&file, &old).unwrap();
    let engine = provider_config(Some(&file), Some(&db), None, &url);
    engine.start_services().await.unwrap();
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/old"]);
    let result = engine.refresh_provider("p").await;
    peer.await.unwrap();
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("restart is required"));
    assert_eq!(engine.provider_nodes("p"), ["p/old"]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), old);
    let encoded = std::fs::read_to_string(&pending).unwrap();
    assert_eq!(
        encoded,
        envelope(
            "p",
            &url,
            &format!("# sing-box-provider-raw: v1\n{updated}")
        )
    );
    let record = engine
        .service_manager()
        .cache_file()
        .unwrap()
        .load_subscription(PENDING)
        .unwrap();
    assert_eq!(record.hash, common::md5_hash(encoded.as_bytes()));
    assert_eq!(record.last_etag, "rev2");
    stop(&engine).await;
    drop(engine);
    let next = provider_config(Some(&file), Some(&db), None, &url);
    next.start_services().await.unwrap();
    next.start_providers().await.unwrap();
    assert_eq!(next.provider_nodes("p"), ["p/next"]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), old);
    stop(&next).await;
}

// The real sidecar must never be used here. The fixture runner builds
// endpoint/tsnet-go/mock and installs its exact path in both variables.
#[cfg(unix)]
#[tokio::test]
#[ignore = "requires the local batch109 mock sidecar"]
async fn batch109_tailscale_rebind_reaches_started_sidecar() {
    let mock = std::env::var("BATCH109_MOCK").unwrap();
    assert_eq!(std::env::var("SING_BOX_TSNET_LIB").unwrap(), mock);
    assert!(std::path::Path::new(&mock).is_file());
    let config = serde_json::json!({
        "endpoints":[{"type":"tailscale","tag":"ts","hostname":"fixture","state_directory":path("ts").with_extension("state")}],
        "outbounds":[{"type":"direct","tag":"local"}],"route":{"final":"local"}
    });
    let engine = Engine::new(option::parse(&config.to_string()).unwrap());
    engine.reset_network();
    engine.start_inbounds().await.unwrap();
    let status = engine.tailscale_status_snapshot().await;
    assert_eq!(status["endpoints"][0]["dns_name"], "mock.ts.net");
    for i in 1..=2 {
        engine.reset_network();
        let expected = format!("rebound-{i}.invalid");
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let status = engine.tailscale_status_snapshot().await;
                if status["endpoints"][0]["dns_name"] == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("started tsnet handle did not rebind");
        eprintln!("mock rebind count={i}");
    }
    engine.close_endpoints().await;
    engine.reset_network();
    assert_eq!(
        engine.tailscale_status_snapshot().await["endpoints"][0]["started"],
        false
    );
    stop(&engine).await;
}

#[tokio::test]
async fn batch109_pending_refresh_200_then_304_stays_staged() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let db = path("revalidate");
    let file = db.with_extension("cache");
    let pending = file.with_extension("cache.pending");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/fixture", listener.local_addr().unwrap());
    let old = candidate("old");
    let newer = candidate("newer");
    let body = newer
        .strip_prefix("# sing-box-provider-raw: v1\n")
        .unwrap()
        .to_owned();
    let peer = tokio::spawn(async move {
        for (status, content) in [("200 OK", body.as_str()), ("304 Not Modified", "")] {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            if status.starts_with("304") {
                let request = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                assert!(request.contains("if-none-match: rev2"));
            }
            s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: rev2\r\nConnection: close\r\n\r\n{content}",content.len()).as_bytes()).await.unwrap();
        }
    });
    let engine = provider_config(Some(&file), Some(&db), None, &url);
    engine.start_services().await.unwrap();
    let cache = engine.service_manager().cache_file().unwrap();
    let initial = envelope("p", &url, &candidate("candidate"));
    std::fs::write(&file, &old).unwrap();
    std::fs::write(&pending, &initial).unwrap();
    for (key, content, etag) in [("p", &old, "old"), (PENDING, &initial, "candidate")] {
        let mut record = saved(content, etag, true);
        record.url_hash = common::sha256_hash(url.as_bytes()).to_vec();
        cache.save_subscription(key, &record);
    }
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/candidate"]);
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(3), engine.refresh_provider("p"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(engine.provider_nodes("p"), ["p/newer"]);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), old);
        assert_eq!(
            std::fs::read_to_string(&pending).unwrap(),
            envelope("p", &url, &newer)
        );
        assert_eq!(cache.load_subscription("p").unwrap().last_etag, "old");
    }
    peer.await.unwrap();
    engine.start_inbounds().await.unwrap();
    assert!(!pending.exists());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), newer);
    let record = cache.load_subscription("p").unwrap();
    assert_eq!(record.hash, common::md5_hash(newer.as_bytes()));
    assert_eq!(record.last_etag, "rev2");
    assert!(cache
        .load_subscription(PENDING)
        .is_none_or(|v| v.url_hash.is_empty()));
    stop(&engine).await;
}

#[tokio::test]
async fn batch109_pending_failed_promotion_retains_retry() {
    let file = path("retry").with_extension("cache");
    let pending = file.with_extension("cache.pending");
    std::fs::create_dir(&file).unwrap();
    let next = candidate("next");
    let encoded = envelope("p", PROVIDER_URL, &next);
    std::fs::write(&pending, &encoded).unwrap();
    let engine = provider_config(Some(&file), None, None, PROVIDER_URL);
    engine.start_inbounds().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/next"]);
    assert_eq!(std::fs::read_to_string(&pending).unwrap(), encoded);
    stop(&engine).await;
    std::fs::remove_dir(&file).unwrap();
    let retry = provider_config(Some(&file), None, None, PROVIDER_URL);
    retry.start_inbounds().await.unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), next);
    assert!(!pending.exists());
    stop(&retry).await;
}
