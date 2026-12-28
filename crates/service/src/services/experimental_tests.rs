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
        leftover: Vec::new(),
    };
    let (ms, id) = parse_obs_cursor(&request).unwrap().unwrap();
    assert_eq!(ms, 1_700_000_000_123);
    assert_eq!(id, "abc");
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

#[test]
fn cache_file_large_cache_reopen_and_incremental_commit() {
    // Detail batch 2: a large cache reopens without
    // materializing the tree, and one small mutation
    // commits by dirty path only (pages loaded/written
    // bounded, independent of database size).
    let dir = std::env::temp_dir().join(format!(
        "netlab-cache-large-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cache.db");
    let logger = Arc::new(common::Logger::new(true, None, None, false, false).unwrap());
    let open = |logger: Arc<common::Logger>| {
        CacheFile::open(
            path.to_string_lossy().into_owned(),
            String::new(),
            false,
            true,
            false,
            Duration::from_secs(60),
            0,
            Duration::ZERO,
            logger,
        )
        .unwrap()
    };
    let cache = open(logger.clone());
    for batch in 0..20u32 {
        for i in 0..1000u32 {
            let n = batch * 1000 + i;
            cache.store_dns_entry(
                "local",
                &format!("host-{n:06}.example."),
                1,
                u64::MAX / 2,
                &[7u8; 120],
            );
        }
        cache.flush();
    }
    cache.store_selected("group", "member");
    let file_pages = std::fs::metadata(&path).unwrap().len() / 4096;
    assert!(file_pages > 300, "fixture spans {file_pages} pages");
    drop(cache);

    // Reopen the large cache: point reads work, and one
    // selection change commits incrementally.
    let cache = open(logger);
    assert_eq!(
        cache.load_selected().get("group").map(String::as_str),
        Some("member")
    );
    let (message, _expire) = cache
        .load_dns_entry("local", "host-010000.example.", 1)
        .expect("dns entry survives reopen");
    assert_eq!(message.len(), 120);
    cache.store_selected("group", "other");
    let stats = cache.last_commit_stats().expect("commit recorded");
    assert!(
        stats.loaded_pages <= 8,
        "loaded {} pages of {file_pages} for one store_selected",
        stats.loaded_pages
    );
    assert!(
        stats.written_pages <= 10,
        "wrote {} pages of {file_pages} for one store_selected",
        stats.written_pages
    );
    assert_eq!(
        cache.load_selected().get("group").map(String::as_str),
        Some("other")
    );
    // The image stays readable by the independent
    // full-tree parser (official format compatibility).
    let bytes = std::fs::read(&path).unwrap();
    crate::bbolt::parse(&bytes).unwrap();
    drop(cache);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cache_file_legacy_json_still_migrates() {
    // Compatibility with the pre-bbolt JSON cache.db this
    // kernel used to write.
    let dir = std::env::temp_dir().join(format!(
        "netlab-cache-legacy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cache.db");
    std::fs::write(
        &path,
        br#"{"version":1,"namespaces":{"":{"mode":"global","selected":{"group":"member"}}}}"#,
    )
    .unwrap();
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
    assert_eq!(cache.load_mode().as_deref(), Some("global"));
    assert_eq!(
        cache.load_selected().get("group").map(String::as_str),
        Some("member")
    );
    let bytes = std::fs::read(&path).unwrap();
    crate::bbolt::parse(&bytes).unwrap();
    drop(cache);
    let _ = std::fs::remove_dir_all(&dir);
}
