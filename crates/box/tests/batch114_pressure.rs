use singbox::Engine;
#[tokio::test]
async fn batch114_same_pressure_reaches_each_live_engine_once() {
    let make = || {
        Engine::new(option::parse(r#"{"dns":{"servers":[{"type":"hosts","tag":"h","predefined":{"p.test":["192.0.2.2"]}}],"final":"h"}}"#).unwrap())
    };
    let first = make();
    let second = make();
    for engine in [&first, &second] {
        engine
            .dns_exchange(&dns::Message::query(5, "p.test", dns::TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(engine.memory_stats().dns_cache_entries, 1);
    }
    for engine in [&first, &second] {
        let level = common::MemoryTrimLevel::Critical;
        assert!(engine.trim_memory(level).caches_cleared);
        assert_eq!(engine.memory_stats().dns_cache_entries, 0);
        assert!(engine.trim_memory(level).coalesced);
    }
}
