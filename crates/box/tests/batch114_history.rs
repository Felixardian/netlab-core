use singbox::Engine;

#[tokio::test]
async fn batch114_gc_honors_recent_window_and_preserves_totals() {
    let engine=Engine::new(option::parse(r#"{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"d"}],"experimental":{"observability":{"enabled":true,"recent_connections":2,"recent_ttl":"30m"}}}"#).unwrap());
    engine.start_services().await.unwrap();
    let table = engine.tunnel_manager();
    let target = common::Target {
        host: "192.0.2.1".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "test".into(),
        meta: Default::default(),
    };
    for _ in 0..3 {
        let tracker = engine
            .service_manager()
            .new_flow_tracker(&target, "d", None);
        tracker.count_forward(10);
        tracker.close_flow(adapter::FlowCloseReason::Finished);
    }
    let recent = table.recent_connections_snapshot();
    assert_eq!(recent.len(), 2);
    recent[0]
        .closed_unix_ms
        .store(1, std::sync::atomic::Ordering::Relaxed);
    assert!(
        engine
            .trim_memory(common::MemoryTrimLevel::Low)
            .caches_cleared
    );
    let kept = table.recent_connections_snapshot();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, recent[1].id);
    assert_eq!(engine.clear_memory_caches().recent_connection_records, 1);
    assert_eq!(table.traffic_totals(), (30, 0));
    engine.close_tasks();
}
