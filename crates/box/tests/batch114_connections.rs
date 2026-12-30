use singbox::Engine;

#[tokio::test]
async fn batch114_connection_leave_is_idempotent_and_identity_checked() {
    let engine = Engine::new(
        option::parse(r#"{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"d"}]}"#)
            .unwrap(),
    );
    let target = common::Target {
        host: "192.0.2.1".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "test".into(),
        meta: Default::default(),
    };
    let tracker = engine
        .service_manager()
        .new_flow_tracker(&target, "d", None);
    let table = engine.tunnel_manager();
    assert_eq!(table.connection_count(), 1);
    let info = table.connections_snapshot().pop().unwrap();
    tracker.count_forward(17);
    tracker.count_reverse(21);
    tracker.close_flow(adapter::FlowCloseReason::Finished);
    let closed = info
        .closed_unix_ms
        .load(std::sync::atomic::Ordering::Relaxed);
    table.finish_connection(&info, 1000, None, closed + 1);
    assert_eq!(table.connection_count(), 0);
    assert_eq!(table.recent_connections_snapshot().len(), 1);
    assert_eq!(
        info.closed_unix_ms
            .load(std::sync::atomic::Ordering::Relaxed),
        closed
    );
    assert_eq!(table.traffic_totals(), (17, 21));
}

#[tokio::test]
async fn batch114_abandoned_half_open_flow_is_unregistered() {
    let engine = Engine::new(
        option::parse(r#"{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"d"}]}"#)
            .unwrap(),
    );
    let target = common::Target {
        host: "192.0.2.1".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "test".into(),
        meta: Default::default(),
    };
    let table = engine.tunnel_manager();
    let tracker = engine
        .service_manager()
        .new_flow_tracker(&target, "d", None);
    assert_eq!(table.connection_count(), 1);
    drop(tracker);
    assert_eq!(table.connection_count(), 0);
    assert_eq!(table.recent_connections_snapshot().len(), 1);
}
