use super::*;

fn response(rec_unix_secs: i64, xmt_unix_secs: i64) -> [u8; 48] {
    let mut packet = [0u8; 48];
    // Deliberately invalid per RFC 5905 (LI=3, mode=3,
    // stratum=0 kiss-of-death): upstream accepts it.
    packet[0] = 0b11_100_011;
    packet[1] = 0;
    for (at, secs) in [(32, rec_unix_secs), (40, xmt_unix_secs)] {
        let ntp_secs = (secs + 2_208_988_800) as u32;
        packet[at..at + 4].copy_from_slice(&ntp_secs.to_be_bytes());
    }
    packet
}

#[test]
fn request_header_and_transmit() {
    let packet = ntp_request_with_transmit([1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(packet[0], 0b11_100_011);
    assert_eq!(&packet[40..48], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(packet[1..40].iter().all(|b| *b == 0));
}

#[test]
fn offset_formula_no_validation() {
    // Sent at unix 1000, received at 1002 (2s RTT); server
    // received at 1011 and transmitted at 1011 (server
    // clock 10s ahead, no server processing time):
    // offset = ((1011-1000) + (1011-1002)) / 2 = 10s.
    let sent = UNIX_EPOCH + Duration::from_secs(1000);
    let received = UNIX_EPOCH + Duration::from_secs(1002);
    let offset = ntp_clock_offset_nanos(&response(1011, 1011), sent, received).unwrap();
    assert_eq!(offset, 10_000_000_000);
    // Short packet is the only rejection.
    assert!(ntp_clock_offset_nanos(&[0u8; 47], sent, received).is_err());
}

#[test]
fn detour_resolve_locally_rule() {
    assert!(ntp_detour_resolves_locally("time.apple.com", Some("local")));
    assert!(!ntp_detour_resolves_locally("time.apple.com", None));
    assert!(!ntp_detour_resolves_locally("time.apple.com", Some("")));
    assert!(!ntp_detour_resolves_locally("127.0.0.1", Some("local")));
}

#[test]
fn ticker_grid_collapses_missed_ticks() {
    let interval = Duration::from_secs(10);
    // Sync for tick 1 finished at 15s: next is tick 2 (20s).
    assert_eq!(ntp_next_tick(1, Duration::from_secs(15), interval), 2);
    // Finished at 25s: tick 2 already due, fires now.
    assert_eq!(ntp_next_tick(1, Duration::from_secs(25), interval), 2);
    // Finished at 35s: ticks 2 and 3 missed, collapse to
    // one immediate sync (tick 3), then tick 4 at 40s.
    assert_eq!(ntp_next_tick(1, Duration::from_secs(35), interval), 3);
    assert_eq!(ntp_next_tick(3, Duration::from_secs(35), interval), 4);
}
#[test]
fn cache_file_flock_is_exclusive() {
    // bbolt lifetime flock: a second open of the same
    // path blocks (here: short timeout via try_flock
    // directly) until the holder drops.
    let dir = std::env::temp_dir().join(format!("netlab-flock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cache.db");
    let first = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .unwrap();
    assert!(super::try_flock(&first, Duration::from_millis(100)));
    let second = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert!(!super::try_flock(&second, Duration::from_millis(100)));
    drop(first);
    assert!(super::try_flock(&second, Duration::from_millis(100)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn close_hook_stops_ticker_loop() {
    // N6: close_ntp stops the periodic loop promptly
    // (upstream Service.Close) instead of it running until
    // engine drop / next wake check.
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let requests = Arc::new(AtomicU64::new(0));
    let counter = requests.clone();
    let server_task = runtime::spawn_scoped(async move {
        let mut buf = [0u8; 512];
        while let Ok((_, peer)) = server.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let _ = server.send_to(&response(now, now), peer).await;
        }
    });
    let options = option::parse(&format!(
        r#"{{"ntp":{{"enabled":true,"server":"127.0.0.1",
            "server_port":{port},"interval":"200ms"}}}}"#
    ))
    .unwrap();
    let engine = Arc::new(Engine::new(options));
    engine.start_ntp().await;
    // First sync plus at least two ticker syncs.
    for _ in 0..50 {
        if requests.load(Ordering::SeqCst) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(requests.load(Ordering::SeqCst) >= 3);
    assert!(!engine.ntp_closed());
    engine.close_ntp();
    assert!(engine.ntp_closed());
    // Idempotent.
    engine.close_ntp();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let settled = requests.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(requests.load(Ordering::SeqCst), settled);
    server_task.abort();
}

#[tokio::test]
async fn close_during_first_sync_aborts_promptly() {
    // First sync against a silent server would otherwise sit
    // in the exchange until its deadline; close_ntp during
    // it must return start_ntp promptly and not spawn the
    // ticker.
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let requests = Arc::new(AtomicU64::new(0));
    let counter = requests.clone();
    let server_task = runtime::spawn_scoped(async move {
        let mut buf = [0u8; 512];
        while server.recv_from(&mut buf).await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
            // Never reply.
        }
    });
    let options = option::parse(&format!(
        r#"{{"ntp":{{"enabled":true,"server":"127.0.0.1",
            "server_port":{port},"interval":"200ms"}}}}"#
    ))
    .unwrap();
    let engine = Arc::new(Engine::new(options));
    let starter = {
        let engine = engine.clone();
        runtime::spawn_scoped(async move { engine.start_ntp().await })
    };
    for _ in 0..50 {
        if requests.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(requests.load(Ordering::SeqCst), 1, "first sync in flight");
    engine.close_ntp();
    tokio::time::timeout(Duration::from_secs(2), starter)
        .await
        .expect("start_ntp returns promptly after close")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(requests.load(Ordering::SeqCst), 1, "no ticker after close");
    server_task.abort();
}

#[test]
fn detour_provider_dependency_detection() {
    // N3: first sync defers only when the detour can resolve
    // through not-yet-loaded (local/remote) provider nodes.
    let waits = |config: &str| {
        let engine = Engine::new(option::parse(config).unwrap());
        engine.ntp_detour_waits_for_providers()
    };
    let remote = r#""providers":[{"type":"remote","tag":"p",
        "url":"http://127.0.0.1:9/sub","update_interval":"-1s"}]"#;
    // Direct detour with an unrelated remote provider: no wait.
    assert!(!waits(&format!(
        r#"{{"ntp":{{"enabled":true,"detour":"direct"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],{remote}}}"#
    )));
    // Provider node tag directly.
    assert!(waits(&format!(
        r#"{{"ntp":{{"enabled":true,"detour":"p/node"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],{remote}}}"#
    )));
    // Selector bound to the remote provider.
    assert!(waits(&format!(
        r#"{{"ntp":{{"enabled":true,"detour":"sel"}},
            "outbounds":[{{"type":"direct","tag":"direct"}},
                         {{"type":"selector","tag":"sel","providers":["p"]}}],
            {remote}}}"#
    )));
    // Leaf whose own detour chain ends in a provider-bound group.
    assert!(waits(&format!(
        r#"{{"ntp":{{"enabled":true,"detour":"leaf"}},
            "outbounds":[{{"type":"socks","tag":"leaf","server":"127.0.0.1",
                           "server_port":1080,"detour":"sel"}},
                         {{"type":"selector","tag":"sel","use_all_providers":true}}],
            {remote}}}"#
    )));
    // Inline providers load at construction: never defer.
    assert!(!waits(
        r#"{"ntp":{"enabled":true,"detour":"sel"},
            "outbounds":[{"type":"selector","tag":"sel","providers":["p"]}],
            "providers":[{"type":"inline","tag":"p","outbounds":[
                {"type":"socks","tag":"node","server":"127.0.0.1","server_port":1080}]}]}"#
    ));
    // No detour: never defer.
    assert!(!waits(&format!(
        r#"{{"ntp":{{"enabled":true}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],{remote}}}"#
    )));
}

#[tokio::test]
async fn first_sync_waits_for_provider_initial_load() {
    // N3: detour is a local-provider node that does not exist
    // during the services stage. start_ntp must not attempt
    // (and fail) the first sync before start_providers; the
    // sync runs right after initial load instead of waiting
    // for the first interval tick (1h here).
    let dir = std::env::temp_dir().join(format!("netlab-ntp-provider-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sub.json");
    std::fs::write(
        &path,
        r#"{"outbounds":[{"type":"socks","tag":"node",
            "server":"127.0.0.1","server_port":9}]}"#,
    )
    .unwrap();
    let config = format!(
        r#"{{"log":{{"disabled":true}},
            "ntp":{{"enabled":true,"server":"127.0.0.1","server_port":123,
                    "interval":"1h","detour":"p/node"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "providers":[{{"type":"local","tag":"p","path":{}}}]}}"#,
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let engine = Arc::new(Engine::new(option::parse(&config).unwrap()));
    engine.start_ntp().await;
    // Deferred: no attempt yet (pre-fix this already recorded
    // "unknown outbound: p/node").
    let status = engine.ntp_status();
    assert!(status.last_sync_unix.is_none(), "{status:?}");
    assert!(status.last_error.is_none(), "{status:?}");
    engine.start_providers().await.unwrap();
    assert_eq!(engine.provider_nodes("p"), ["p/node"]);
    // The deferred sync now attempts through the loaded node
    // (dead socks server: an error, but not "unknown outbound").
    let mut status = engine.ntp_status();
    for _ in 0..100 {
        if status.last_error.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        status = engine.ntp_status();
    }
    let error = status.last_error.expect("deferred sync attempted");
    assert!(!error.contains("unknown outbound"), "{error}");
    engine.close_ntp();
    let _ = std::fs::remove_dir_all(&dir);
}
