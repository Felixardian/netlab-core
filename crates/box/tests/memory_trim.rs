//! Graded host memory-pressure trim behaviour (detail
//! batch 6), via sing-box JSON config + Engine API. The
//! Android TRIM_MEMORY_* mapping and the coalescing gate
//! are unit-tested in common::memory_trim; the pool grading
//! in common::buffer_pool. This test proves the engine
//! wiring: Moderate touches only the pool, Critical clears
//! caches + collects, and a same-level repeat inside the
//! coalesce window is a no-op. (The gate is process-wide,
//! so this file runs one trim sequence in one test.)

use singbox::Engine;
use std::sync::Arc;

fn engine(json: &str) -> Arc<Engine> {
    Engine::new(option::parse(json).unwrap())
}

#[tokio::test]
async fn trim_memory_is_graded_and_coalesced() {
    let engine = engine(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"final":"direct"}}"#,
    );
    // Seed the global pool above its low-water marks.
    let held: Vec<_> = (0..32).map(|_| common::acquire_buffer(4096)).collect();
    drop(held);
    let (pooled_before, _, _) = common::buffer_pool_stats();
    assert!(pooled_before > 0, "pool seeded");

    // Moderate: pool to low-water, caches untouched, no
    // allocator collect (cheap signal, no DNS churn).
    let report = engine.trim_memory(common::MemoryTrimLevel::Moderate);
    assert!(!report.coalesced);
    assert!(!report.caches_cleared);
    assert!(!report.allocator_collect);
    let (pooled_moderate, _, _) = common::buffer_pool_stats();
    assert!(
        pooled_moderate < pooled_before,
        "moderate released pool buffers: {pooled_before} -> {pooled_moderate}"
    );

    // Same level inside the coalesce window: no-op.
    let report = engine.trim_memory(common::MemoryTrimLevel::Moderate);
    assert!(report.coalesced);
    assert_eq!(report.pool_buffers_released, 0);

    // Escalation always runs: Critical empties the pool,
    // clears caches and collects (Linux/glibc CI:
    // malloc_trim; Android: mi_collect).
    let held: Vec<_> = (0..32).map(|_| common::acquire_buffer(4096)).collect();
    drop(held);
    let report = engine.trim_memory(common::MemoryTrimLevel::Critical);
    assert!(!report.coalesced);
    assert!(report.caches_cleared);
    assert!(report.pool_buffers_released > 0);
    let (pooled_critical, pooled_bytes, _) = common::buffer_pool_stats();
    assert_eq!(pooled_critical, 0);
    assert_eq!(pooled_bytes, 0);
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    assert!(report.allocator_collect);

    // The manual broom now also empties the pool.
    let held: Vec<_> = (0..16).map(|_| common::acquire_buffer(4096)).collect();
    drop(held);
    let report = engine.clear_memory_caches();
    assert!(report.pool_buffers_released > 0);
    assert_eq!(common::buffer_pool_stats().0, 0);
}

#[tokio::test]
async fn idle_flow_watcher_releases_on_finish_and_force_close() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    struct Signal(AtomicBool);
    impl adapter::FlowHandle for Signal {
        fn close_flow(&self) {
            self.0.store(true, Ordering::SeqCst);
        }
        fn is_closed(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }
    let engine = engine(r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#);
    let target = common::Target {
        host: "192.0.2.1".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "test".into(),
        meta: Default::default(),
    };
    // No interrupt, legacy interrupt without Notify, API force closure.
    for action in 0..3 {
        let tracker = engine
            .service_manager()
            .new_flow_tracker(&target, "d", None);
        let handle = Arc::new(Signal(AtomicBool::new(false)));
        let interrupt = Arc::new(Signal(AtomicBool::new(false)));
        if action == 1 {
            tracker.set_interrupt(Some(interrupt.clone()));
        }
        tracker.attach_flow(handle.clone());
        tokio::task::yield_now().await;
        if action == 1 {
            interrupt.0.store(true, Ordering::SeqCst);
        }
        if action == 2 {
            engine.close_all_connections();
        }
        if action != 0 {
            tokio::time::timeout(Duration::from_secs(3), async {
                while !handle.0.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("force or legacy interrupt");
        }
        tracker.close_flow(adapter::FlowCloseReason::Finished);
        drop(tracker);
        tokio::time::timeout(Duration::from_secs(3), async {
            while Arc::strong_count(&handle) > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("watcher released dispatcher handle");
        assert_eq!(handle.0.load(Ordering::SeqCst), action != 0);
    }
}
