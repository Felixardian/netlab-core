use super::*;

#[test]
fn go_duration_formatting() {
    assert_eq!(go_duration_string(Duration::ZERO), "0s");
    assert_eq!(go_duration_string(Duration::from_secs(90)), "1m30s");
    assert_eq!(go_duration_string(Duration::from_secs(3600)), "1h0m0s");
    assert_eq!(go_duration_string(Duration::from_millis(1500)), "1.5s");
    assert_eq!(go_duration_string(Duration::from_secs(30 * 60)), "30m0s");
}

#[test]
fn observability_cursor_roundtrip() {
    let cursor = encode_obs_cursor(1_700_000_000_123, "abc");
    let request = Request {
        method: "GET".into(),
        path: "/".into(),
        query: HashMap::from([("cursor".to_string(), cursor)]),
        headers: HashMap::new(),
        body: Vec::new(),
    };
    let (ms, id) = parse_obs_cursor(&request).unwrap().unwrap();
    assert_eq!(ms, 1_700_000_000_123);
    assert_eq!(id, "abc");
}

#[test]
fn v2ray_stats_allowlist_and_query_semantics() {
    // stats.go: empty allow-lists count nothing.
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "experimental":{"v2ray_api":{"listen":"127.0.0.1:0",
            "stats":{"enabled":true,"outbounds":["direct"]}}}}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    let target = Target {
        host: "example.com".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let (up, _) = engine.stats_counters_for(&target, "direct");
    assert_eq!(up.len(), 1);
    let (up, _) = engine.stats_counters_for(&target, "block");
    assert!(up.is_empty());

    // E10: the user counter keys on metadata.User, not
    // AuthUser (stats.go RoutedConnection).
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "experimental":{"v2ray_api":{"listen":"127.0.0.1:0",
            "stats":{"enabled":true,"users":["alice"]}}}}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    let mut target = target;
    target.meta.auth_user = Some("alice".into());
    let (up, _) = engine.stats_counters_for(&target, "direct");
    assert!(up.is_empty(), "auth_user alone must not count");
    target.meta.user = Some("alice".into());
    let (up, down) = engine.stats_counters_for(&target, "direct");
    assert_eq!(up.len(), 1);
    assert_eq!(down.len(), 1);
    // The counter was created under the user>>> name.
    let mut message = Vec::new();
    proto_string(&mut message, 1, "user>>>alice>>>traffic>>>uplink");
    let (status, _, _) = engine.v2ray_api_dispatch(
        "/v2ray.core.app.stats.command.StatsService/GetStats",
        &message,
    );
    assert_eq!(status, 0);

    // GetStats unknown name errors like upstream.
    let mut message = Vec::new();
    proto_string(&mut message, 1, "outbound>>>nope>>>traffic>>>uplink");
    let (status, text, _) = engine.v2ray_api_dispatch(
        "/v2ray.core.app.stats.command.StatsService/GetStats",
        &message,
    );
    assert_eq!(status, 2);
    assert_eq!(
        text.as_deref(),
        Some("outbound>>>nope>>>traffic>>>uplink not found.")
    );

    // QueryStats: patterns field 3, duplicate pattern hits
    // duplicate the counter.
    engine
        .stat_counter("outbound>>>direct>>>traffic>>>uplink")
        .store(7, Ordering::Relaxed);
    let mut message = Vec::new();
    proto_string(&mut message, 3, "direct");
    proto_string(&mut message, 3, "uplink");
    let (status, _, payload) = engine.v2ray_api_dispatch(
        "/v2ray.core.app.stats.command.StatsService/QueryStats",
        &message,
    );
    assert_eq!(status, 0);
    let payload = payload.unwrap();
    let fields = proto_fields(&payload);
    // uplink counter matched twice, downlink once.
    assert_eq!(fields.len(), 3);
}

#[test]
fn cache_file_runtime_corruption_resets_db() {
    // E5 resetDB: damage under a running cache is detected
    // on the next save; the file is deleted and reopened
    // empty instead of the write landing in a corrupt
    // image (or an unlinked inode).
    let dir = std::env::temp_dir().join(format!(
        "netlab-cache-reset-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cache.db");
    let logger = Arc::new(common::Logger::new(true, None, None, false, false).unwrap());
    let cache = CacheFile::open(
        path.to_string_lossy().into_owned(),
        String::new(),
        false,
        false,
        false,
        Duration::from_secs(60),
        0,
        Duration::ZERO,
        logger,
    )
    .unwrap();
    cache.store_selected("group", "member");
    assert_eq!(
        cache.load_selected().get("group").map(String::as_str),
        Some("member")
    );
    // External corruption (flock is advisory): the next
    // save detects it, resets empty, and the triggering
    // write is lost like upstream's failed batch.
    std::fs::write(&path, b"not a bbolt database at all........").unwrap();
    cache.store_mode("global");
    assert!(cache.load_selected().is_empty());
    assert_eq!(cache.load_mode(), None);
    // The reopened file is a valid bbolt image and later
    // writes persist normally.
    let bytes = std::fs::read(&path).unwrap();
    crate::bbolt::parse(&bytes).unwrap();
    cache.store_selected("group", "again");
    assert_eq!(
        cache.load_selected().get("group").map(String::as_str),
        Some("again")
    );
    // A deleted file is recreated with the tree kept.
    std::fs::remove_file(&path).unwrap();
    cache.store_mode("rule");
    assert!(path.exists());
    assert_eq!(
        cache.load_selected().get("group").map(String::as_str),
        Some("again")
    );
    let bytes = std::fs::read(&path).unwrap();
    crate::bbolt::parse(&bytes).unwrap();
    drop(cache);
    let _ = std::fs::remove_dir_all(&dir);
}
