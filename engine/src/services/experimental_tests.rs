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
