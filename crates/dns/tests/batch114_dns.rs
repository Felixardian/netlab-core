//! Only synthetic hosts and a loopback TCP detour. No resolver or public network.
use dns::{Message, Record, TYPE_A, TYPE_AAAA};
use engine::Engine;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn batch114_persistent_cap_and_corrupt_eviction() {
    for (case, remaining, disabled, corrupt) in [
        ("long", 280, false, false),
        ("aged", 5, false, false),
        ("frozen", 0, true, false),
        ("corrupt", 60, false, true),
    ] {
        let path = std::env::temp_dir().join(format!("dns114-{}-{case}.db", std::process::id()));
        let config = format!(
            r#"{{"log":{{"disabled":true}},"dns":{{"servers":[{{"type":"hosts","tag":"h","predefined":{{"cache.test":["192.0.2.2"]}}}}],"final":"h","max_cache_ttl":30,"disable_expire":{disabled}}},"experimental":{{"cache_file":{{"enabled":true,"path":"{}","store_dns":true}}}}}}"#,
            path.display()
        );
        let engine = Engine::new(option::parse(&config).unwrap());
        engine.start_services().await.unwrap();
        let cache = engine.service_manager().cache_file().unwrap();
        let q = Message::query(42, "cache.test", TYPE_A);
        let mut old = q.response_to(0);
        old.answers
            .push(Record::a("cache.test", 300, "192.0.2.1".parse().unwrap()));
        let wire = if corrupt { vec![1, 2, 3] } else { old.encode() };
        cache.store_dns_entry(
            "h",
            "cache.test.",
            TYPE_A,
            common::unix_now() + remaining,
            &wire,
        );
        let reply = engine.dns_exchange(&q, "test").await.unwrap();
        let expected = if disabled { "192.0.2.1" } else { "192.0.2.2" };
        assert_eq!(
            reply.answers[0].ip().unwrap().to_string(),
            expected,
            "{case}"
        );
        assert_eq!(reply.answers[0].ttl, 30, "{case}");
        // Invalidation is version specific, both before and after flush.
        cache.store_dns_entry("h", "race.test.", TYPE_A, 11, &[1]);
        cache.flush();
        cache.store_dns_entry("h", "race.test.", TYPE_A, 12, &[2]);
        cache.delete_dns_entry("h", "race.test.", TYPE_A, 11, &[1]);
        assert_eq!(
            cache.load_dns_entry("h", "race.test.", TYPE_A),
            Some((vec![2], 12))
        );
        cache.flush();
        cache.delete_dns_entry("h", "race.test.", TYPE_A, 12, &[2]);
        assert!(cache.load_dns_entry("h", "race.test.", TYPE_A).is_none());
        engine.close_tasks();
        drop(cache);
        drop(engine);
        let _ = std::fs::remove_file(path);
    }
}

#[tokio::test]
async fn batch114_tcp_detour_probes_once_on_separate_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let server = tokio::spawn(async move {
        while let Ok((mut stream, peer)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                while let Ok(len) = stream.read_u16().await {
                    let mut b = vec![0; len as usize];
                    stream.read_exact(&mut b).await.unwrap();
                    let q = Message::decode(&b).unwrap();
                    let reply = q.response_to(0).encode();
                    stream.write_u16(reply.len() as u16).await.unwrap();
                    stream.write_all(&reply).await.unwrap();
                    tx.send((peer, q.id, q.questions[0].qtype)).await.unwrap();
                }
            });
        }
    });
    let json = format!(
        r#"{{"dns":{{"servers":[{{"type":"tcp","tag":"tcp","server":"127.0.0.1","server_port":{port},"detour":"via"}}],"final":"tcp","disable_cache":true}},"outbounds":[{{"type":"direct","tag":"via"}}]}}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let answer = engine
        .dns_exchange(&Message::query(77, "wire.test", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer.id, 77);
    let mut frames = Vec::new();
    for _ in 0..3 {
        if let Ok(Some(frame)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
            frames.push(frame);
        } else {
            break;
        }
    }
    frames.sort_by_key(|f| f.1);
    assert_eq!(frames.len(), 3, "business and A/AAAA probe: {frames:?}");
    assert_eq!(frames[0].0, frames[1].0);
    assert_ne!(frames[0].0, frames[2].0);
    assert_eq!(
        frames.iter().map(|f| (f.1, f.2)).collect::<Vec<_>>(),
        [(1, TYPE_A), (2, TYPE_AAAA), (77, TYPE_A)]
    );
    server.abort();
}
