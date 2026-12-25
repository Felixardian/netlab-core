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
