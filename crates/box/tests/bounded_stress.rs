//! Resource boundedness batch 4 combined stress: a DNS
//! query flood, UDP short-session churn, a large inline
//! rule-set under route-decision load, and a DEBUG log
//! flood (with oversize entries and identical warnings)
//! all at once. Every queue/counter must stay inside its
//! batch 1-4 bound during the flood, and the engine must
//! recover (DNS answers, UDP echo, route decision, log
//! marker) afterwards. Real UDP loopback is `#[ignore]`d
//! behind SINGBOX_RUST_UDP_TESTS=1 like tests/udp.rs (the
//! dev sandbox blocks UDP send); CI runs it in the
//! mandatory Real UDP step, so it is never silently
//! skipped there.

use singbox::dns::{Message, Record, TYPE_A};
use singbox::udp::UdpAddr;
use singbox::{Engine, LogLevel, Target};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Fake TCP DNS upstream: answers A=127.0.0.1 after a
/// small delay so concurrent exchanges actually overlap
/// (and the batch-2 exchange gate has something to drop).
async fn fake_dns_tcp() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let counter = counter.clone();
            tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        break;
                    }
                    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                    if stream.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let query = Message::decode(&buf).unwrap();
                    let mut resp = query.response_to(0);
                    resp.answers.push(Record::a(
                        &query.questions[0].name,
                        300,
                        Ipv4Addr::new(127, 0, 0, 1),
                    ));
                    let payload = resp.encode();
                    if stream
                        .write_all(&(payload.len() as u16).to_be_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if stream.write_all(&payload).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, count)
}

async fn udp_echo_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

fn target(host: &str, port: u16, network: &str) -> Target {
    Target {
        host: host.into(),
        port,
        network: network.into(),
        inbound: "in".into(),
        meta: Default::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn combined_dns_udp_ruleset_debug_log_flood_stays_bounded_and_recovers() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    let (upstream, upstream_count) = fake_dns_tcp().await;
    let echo = udp_echo_server().await;
    let dir = std::env::temp_dir().join(format!("sing-box-bounded-stress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_path = dir.join("app.log");

    // Large inline rule-set: 20k domain suffixes in one set.
    let suffixes: Vec<String> = (0..20_000)
        .map(|i| format!("\"host{i}.big.test\""))
        .collect();
    let json = format!(
        r#"{{
          "log": {{"level": "debug", "output": "{}"}},
          "dns": {{
            "servers": [{{"type": "tcp", "tag": "up", "server": "127.0.0.1",
                          "server_port": {}}}],
            "final": "up",
            "strategy": "ipv4_only"
          }},
          "outbounds": [
            {{"type": "direct", "tag": "direct"}},
            {{"type": "block", "tag": "block"}}
          ],
          "route": {{
            "rule_set": [{{"type": "inline", "tag": "big",
                           "rules": [{{"domain_suffix": [{}]}}]}}],
            "rules": [
              {{"ip_cidr": "127.0.0.0/8", "outbound": "direct"}},
              {{"rule_set": "big", "outbound": "direct"}}
            ],
            "final": "block",
            "default_domain_resolver": "up"
          }}
        }}"#,
        log_path.display(),
        upstream.port(),
        suffixes.join(",")
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.logger().set_observable(true);
    engine.logger().start().unwrap();
    let mut subscription = engine.logger().subscribe();

    // Warn entries seeded before the flood must survive it
    // (reserved partition: low levels evict only low).
    for i in 0..10 {
        engine
            .logger()
            .log(LogLevel::Warn, format!("protected-warn-{i}"));
    }
    let baseline = engine.memory_stats();
    assert_eq!(baseline.rule_sets, 1);
    assert!(baseline.rule_set_bytes_estimate > 0);
    assert!(
        baseline.rule_set_bytes_estimate < 16 * 1024 * 1024,
        "20k-suffix set estimate {}",
        baseline.rule_set_bytes_estimate
    );

    // --- Four floods at once ---
    let dns_engine = engine.clone();
    let dns_flood = async move {
        let mut set = tokio::task::JoinSet::new();
        for i in 0..1200u16 {
            let engine = dns_engine.clone();
            set.spawn(async move {
                engine
                    .dns_exchange(&Message::query(i, &format!("flood{i}.test"), TYPE_A), "in")
                    .await
            });
        }
        let (mut answered, mut servfail, mut errors) = (0usize, 0usize, 0usize);
        while let Some(joined) = set.join_next().await {
            match joined.unwrap() {
                Ok(resp) if resp.rcode() == 0 && !resp.answers.is_empty() => answered += 1,
                Ok(resp) if resp.rcode() == 2 => servfail += 1,
                Ok(_) => errors += 1,
                Err(_) => errors += 1,
            }
        }
        (answered, servfail, errors)
    };

    let udp_engine = engine.clone();
    let udp_flood = async move {
        let gate = Arc::new(tokio::sync::Semaphore::new(128));
        let mut set = tokio::task::JoinSet::new();
        for i in 0..300u32 {
            let engine = udp_engine.clone();
            let gate = gate.clone();
            set.spawn(async move {
                let _permit = gate.acquire().await.unwrap();
                let conn = match engine
                    .listen_packet(&target("127.0.0.1", echo.port(), "udp"))
                    .await
                {
                    Ok(conn) => conn,
                    Err(e) => return Err(format!("listen_packet: {e}")),
                };
                let payload = format!("udp-short-{i}");
                if let Err(e) = conn
                    .send_to(payload.as_bytes(), &UdpAddr::new("127.0.0.1", echo.port()))
                    .await
                {
                    return Err(format!("send_to: {e}"));
                }
                let (_, data) =
                    match tokio::time::timeout(Duration::from_secs(10), conn.recv_from()).await {
                        Ok(Ok(pair)) => pair,
                        Ok(Err(e)) => return Err(format!("recv_from: {e}")),
                        Err(_) => return Err("recv timeout".to_string()),
                    };
                if data == payload.as_bytes() {
                    Ok(())
                } else {
                    Err(format!("echo mismatch: {data:?}"))
                }
            });
        }
        let mut ok = 0usize;
        let mut first_error = String::new();
        while let Some(joined) = set.join_next().await {
            match joined.unwrap() {
                Ok(()) => ok += 1,
                Err(e) if first_error.is_empty() => first_error = e,
                Err(_) => {}
            }
        }
        (ok, first_error)
    };

    let route_engine = engine.clone();
    let route_flood = tokio::task::spawn_blocking(move || {
        let mut direct = 0usize;
        let mut blocked = 0usize;
        for i in 0..4000 {
            let host = if i % 2 == 0 {
                format!("www.host{}.big.test", i % 20_000)
            } else {
                format!("miss{i}.other.test")
            };
            match route_engine.route_decision(&target(&host, 443, "tcp")) {
                Ok(adapter::RouteDecision::Outbound(tag)) if tag == "direct" => direct += 1,
                Ok(adapter::RouteDecision::Outbound(tag)) if tag == "block" => blocked += 1,
                other => panic!("unexpected route decision: {other:?}"),
            }
        }
        (direct, blocked)
    });

    let log_engine = engine.clone();
    let log_flood = tokio::task::spawn_blocking(move || {
        let logger = log_engine.logger();
        for i in 0..20_000 {
            if i % 1000 == 0 {
                // Oversize entry: truncated at the entrance.
                logger.log(LogLevel::Debug, "z".repeat(100_000));
            } else {
                logger.log(LogLevel::Debug, format!("debug-{i}-{}", "x".repeat(600)));
            }
            if i % 20 == 0 {
                // Identical warnings: limiter suppresses.
                logger.log(LogLevel::Warn, "stress identical warning");
            }
        }
    });

    let ((answered, servfail, dns_errors), (udp_ok, udp_error), route_result, log_result) =
        tokio::time::timeout(Duration::from_secs(120), async {
            tokio::join!(dns_flood, udp_flood, route_flood, log_flood)
        })
        .await
        .expect("combined flood must finish, not queue without bound");
    let (direct, blocked) = route_result.unwrap();
    log_result.unwrap();

    // --- Bounds held ---
    assert_eq!(answered + servfail + dns_errors, 1200);
    assert!(answered > 0, "some DNS queries answered during flood");
    assert!(
        upstream_count.load(Ordering::SeqCst) <= 1200,
        "upstream exchanges bounded by the flood size"
    );
    assert!(
        udp_ok >= 270,
        "UDP short sessions mostly succeed: {udp_ok}/300 first error: {udp_error}"
    );
    assert_eq!((direct, blocked), (2000, 2000));

    // Broadcast lag is reported into the counter, as the
    // real subscribers do.
    if let Err(tokio::sync::broadcast::error::TryRecvError::Lagged(skipped)) =
        subscription.try_recv()
    {
        engine.logger().record_broadcast_lagged(skipped);
    }

    let stats = engine.memory_stats();
    assert!(
        stats.log.ring_entries <= common::LOG_RING_MAX_ENTRIES,
        "{:?}",
        stats.log
    );
    assert!(
        stats.log.ring_bytes <= common::LOG_RING_MAX_BYTES,
        "{:?}",
        stats.log
    );
    assert_eq!(stats.log.pending_entries, 0);
    assert!(stats.log.truncated >= 20, "{:?}", stats.log);
    assert!(stats.log.ring_evicted > 0, "{:?}", stats.log);
    assert!(stats.log.warn_suppressed_total > 0, "{:?}", stats.log);
    assert!(stats.log.broadcast_lagged > 0, "{:?}", stats.log);
    assert_eq!(stats.log.file_write_errors, 0, "{:?}", stats.log);
    // Seeded warnings survived the DEBUG flood.
    let entries = engine.logger().entries();
    for i in 0..10 {
        assert!(
            entries
                .iter()
                .any(|e| e.message == format!("protected-warn-{i}")),
            "protected-warn-{i} evicted by low-level flood"
        );
    }
    assert!(entries
        .iter()
        .all(|e| e.tag.len() + e.message.len() <= common::LOG_ENTRY_MAX_BYTES));
    // DNS gates drained; drops were counted, not queued.
    assert_eq!(
        stats.dns_bounded.exchange_in_flight, 0,
        "{:?}",
        stats.dns_bounded
    );
    assert_eq!(stats.dns_bounded.singleflight_inflight, 0);
    assert!(
        stats.dns_bounded.gate_dropped_global + stats.dns_bounded.gate_dropped_per_server > 0,
        "exchange gate must drop (counted) under flood: {:?}",
        stats.dns_bounded
    );
    assert!(stats.dns_cache_entries <= stats.dns_cache_capacity);
    assert_eq!(stats.rule_sets, 1);
    // Log file rotation bound: at most 3 files, 12MiB total.
    let mut total = 0u64;
    for index in 0..3 {
        let path = if index == 0 {
            log_path.clone()
        } else {
            dir.join(format!("app.log.{index}"))
        };
        if let Ok(meta) = std::fs::metadata(&path) {
            assert!(meta.len() <= 4 * 1024 * 1024, "{path:?} {}", meta.len());
            total += meta.len();
        }
    }
    assert!(total <= 12 * 1024 * 1024, "log files total {total}");
    assert!(!dir.join("app.log.3").exists());

    // --- Recovery ---
    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        engine.dns_exchange(&Message::query(7, "recovery.test", TYPE_A), "in"),
    )
    .await
    .expect("DNS recovers after flood")
    .unwrap();
    assert_eq!(resp.rcode(), 0);
    assert_eq!(
        resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );

    let conn = engine
        .listen_packet(&target("127.0.0.1", echo.port(), "udp"))
        .await
        .unwrap();
    conn.send_to(b"recovery", &UdpAddr::new("127.0.0.1", echo.port()))
        .await
        .unwrap();
    let (_, data) = tokio::time::timeout(Duration::from_secs(10), conn.recv_from())
        .await
        .expect("UDP recovers after flood")
        .unwrap();
    assert_eq!(data, b"recovery");
    drop(conn);

    engine.logger().log(LogLevel::Info, "recovery-marker");
    assert!(engine
        .logger()
        .entries()
        .iter()
        .any(|e| e.message == "recovery-marker"));
    let stats = engine.memory_stats();
    assert_eq!(stats.dns_bounded.exchange_in_flight, 0);
    assert!(stats.log.ring_entries <= common::LOG_RING_MAX_ENTRIES);

    let _ = std::fs::remove_dir_all(dir);
}
