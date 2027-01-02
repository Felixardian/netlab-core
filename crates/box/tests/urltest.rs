//! URLTest health-check behavior (protocol/group/urltest.go,
//! common/urltest/urltest.go) + selector persistence, via sing-box JSON.

use singbox::Engine;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// HTTP probe target: answers HEAD with 204.
async fn probe_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

/// One budget includes every interim response. A cancelled run
/// neither publishes a partial result nor evicts the old sample.
#[tokio::test]
async fn batch80_urltest_interim_deadline_preserves_history() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        // The initial PostStart probe precedes the manual checks.
        for step in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 1024];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            let hints = b"HTTP/1.1 103 Early Hints\r\n\r\n";
            let final_head = b"HTTP/1.1 204 No Content\r\n\r\n";
            match step {
                0 | 1 => stream.write_all(final_head).await.unwrap(),
                2 => {
                    stream.write_all(hints).await.unwrap();
                    // No final response. The client must close on timeout.
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                }
                _ => {
                    stream.write_all(hints).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    stream.write_all(final_head).await.unwrap();
                }
            }
        }
    });
    let config = format!(
        r#"{{"log":{{"disabled":true}},"outbounds":[
        {{"type":"direct","tag":"leaf"}},
        {{"type":"urltest","tag":"auto","outbounds":["leaf"],
          "url":"http://{addr}/","interval":"1h","idle_timeout":"2h"}}
    ]}}"#
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    let first = engine
        .group_delay_check("auto", "", Duration::from_secs(3))
        .await
        .unwrap();
    assert!(first.contains_key("leaf"));
    let prior = engine.urltest_latencies("auto");
    let selected = engine.urltest_selected("auto");
    for budget in [Duration::ZERO, Duration::from_millis(200)] {
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            engine.group_delay_check("auto", "", budget),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.is_empty(), "{result:?}");
        assert_eq!(engine.urltest_latencies("auto"), prior);
        assert_eq!(engine.urltest_selected("auto"), selected);
    }
    let next = engine
        .group_delay_check("auto", "", Duration::from_secs(3))
        .await
        .unwrap();
    assert!(next["leaf"] >= 30, "{next:?}");
    tokio::time::timeout(Duration::from_secs(2), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn batch80_urltest_unified_second_head_shares_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        // Reply to both startup HEADs before stalling the second
        // HEAD of the manual check on a separate connection.
        for startup in [true, false] {
            let (mut stream, _) = listener.accept().await.unwrap();
            for i in 0..2 {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                assert!(head.starts_with(b"HEAD "));
                if startup || i == 0 {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    stream
                        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                        .await
                        .unwrap();
                }
            }
            if startup {
                continue;
            }
            let mut buf = [0; 1];
            assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        }
    });
    let config = format!(
        r#"{{"log":{{"disabled":true}},
        "experimental":{{"urltest_unified_delay":true}},
        "outbounds":[{{"type":"direct","tag":"leaf"}},
        {{"type":"urltest","tag":"auto","outbounds":["leaf"],"url":"http://{addr}/"}}]}}"#
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_inbounds().await.unwrap();
    let prior = engine.urltest_latencies("auto");
    assert!(prior.contains_key("leaf"));
    let result = engine
        .group_delay_check("auto", "", Duration::from_millis(500))
        .await
        .unwrap();
    assert!(result.is_empty(), "{result:?}");
    assert_eq!(engine.urltest_latencies("auto"), prior);
    tokio::time::timeout(Duration::from_secs(2), peer)
        .await
        .unwrap()
        .unwrap();
}

/// Minimal SOCKS5 server that delays the connect reply, to make its
/// member measurably slower.
async fn slow_socks_server(delay: Duration) -> SocketAddr {
    counted_slow_socks(delay).await.0
}

async fn counted_slow_socks(delay: Duration) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted = count.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = [0u8; 3];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 4];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let _ = stream.read_exact(&mut ip).await;
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = stream.read_exact(&mut len).await;
                        let mut name = vec![0u8; len[0] as usize];
                        let _ = stream.read_exact(&mut name).await;
                        String::from_utf8_lossy(&name).into_owned()
                    }
                    _ => return,
                };
                let mut port = [0u8; 2];
                let _ = stream.read_exact(&mut port).await;
                tokio::time::sleep(delay).await;
                let Ok(mut upstream) =
                    TcpStream::connect((host.as_str(), u16::from_be_bytes(port))).await
                else {
                    return;
                };
                let _ = stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    (addr, count)
}

fn engine(json: &str) -> Arc<Engine> {
    Engine::new(option::parse(json).unwrap())
}

#[tokio::test]
async fn dead_member_repicks_to_alive() {
    let probe = probe_server().await;
    // Dead member first: socks to a port nothing listens on.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["dead","direct"],
              "url":"http://127.0.0.1:{}/generate_204","interval":"1h","idle_timeout":"2h"}},
            {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":{dead_port}}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"auto"}}}}"#,
        probe.port()
    );
    let engine = engine(&json);
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies.contains_key("direct"), "{latencies:?}");
    assert!(!latencies.contains_key("dead"), "{latencies:?}");
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("direct"));
    assert_eq!(engine.urltest_latencies("auto"), latencies);
}

#[tokio::test]
async fn tolerance_keeps_slower_first_member() {
    let probe = probe_server().await;
    let slow = slow_socks_server(Duration::from_millis(150)).await;
    let make = |tolerance: u16| {
        engine(&format!(
            r#"{{"outbounds":[
                {{"type":"urltest","tag":"auto","outbounds":["slow","direct"],
                  "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h",
                  "tolerance":{tolerance}}},
                {{"type":"socks","tag":"slow","server":"127.0.0.1","server_port":{}}},
                {{"type":"direct","tag":"direct"}}],
               "route":{{"final":"auto"}}}}"#,
            probe.port(),
            slow.port()
        ))
    };
    // Huge tolerance: faster member does not beat first by > tolerance.
    let engine = make(10000);
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies["slow"] > latencies["direct"], "{latencies:?}");
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("slow"));
    // Tiny tolerance: fastest wins.
    let engine = make(1);
    engine.urltest_check("auto").await.unwrap();
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("direct"));
}

#[tokio::test]
async fn startup_urltest_selects_fastest_before_first_dial() {
    // D05: PostStart completes the URLTest check before start
    // returns, so the first dial sees the measured fastest member.
    let probe = probe_server().await;
    let (slow, connections) = counted_slow_socks(Duration::from_millis(120)).await;
    let engine = engine(&format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["slow","direct"],
              "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h",
              "tolerance":1}},
            {{"type":"socks","tag":"slow","server":"127.0.0.1","server_port":{}}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"auto"}}}}"#,
        probe.port(),
        slow.port()
    ));
    use std::sync::atomic::Ordering;
    let start = std::time::Instant::now();
    engine.start_inbounds().await.unwrap();
    let startup = start.elapsed();
    let selected = engine.urltest_selected("auto");
    let latencies = engine.urltest_latencies("auto");
    let before = connections.load(Ordering::SeqCst);
    let echo = echo_server().await;
    let start = std::time::Instant::now();
    let mut stream = engine.dial(&target(echo)).await.unwrap();
    assert!(echo_roundtrip(&mut stream, b"first").await);
    let after = connections.load(Ordering::SeqCst);
    eprintln!("D05 startup_us={} first_us={} slow_before={before} slow_after={after} selected={selected:?}", startup.as_micros(), start.elapsed().as_micros());
    engine.close_tasks();
    assert_eq!(selected.as_deref(), Some("direct"));
    assert!(latencies["direct"] < latencies["slow"]);
    assert_eq!((before, after), (1, 1), "only the startup probe used SOCKS");
}

#[tokio::test]
async fn startup_urltest_bounds_groups_and_members() {
    use serde_json::json;
    use std::sync::Mutex;

    // Distinct members prevent shared history from suppressing probes.
    // Each listener identifies its group independently of accept order.
    #[derive(Default)]
    struct Stats {
        active: HashMap<usize, usize>,
        total: usize,
        groups: usize,
        members: usize,
        requests: usize,
    }
    for groups in [1, 4, 12] {
        let stats = Arc::new(Mutex::new(Stats::default()));
        let mut outbounds = Vec::new();
        for i in 0..groups {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            let members: Vec<_> = (0..12).map(|j| format!("m{i}-{j}")).collect();
            for tag in &members {
                outbounds.push(json!({"type":"direct","tag":tag}));
            }
            outbounds.push(json!({"type":"urltest","tag":format!("g{i}"),
                "outbounds":members,"url":url,"interval":"1h","idle_timeout":"2h"}));
            let shared = stats.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let shared = shared.clone();
                    tokio::spawn(async move {
                        let mut buf = [0; 1024];
                        let n = stream.read(&mut buf).await.unwrap();
                        assert!(buf[..n].starts_with(b"HEAD"));
                        {
                            let mut s = shared.lock().unwrap();
                            *s.active.entry(i).or_default() += 1;
                            s.requests += 1;
                            s.groups = s.groups.max(s.active.len());
                            s.members = s.members.max(s.active[&i]);
                            s.total = s.total.max(s.active.values().sum());
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        {
                            let mut s = shared.lock().unwrap();
                            let n = s.active.get_mut(&i).unwrap();
                            *n -= 1;
                            if *n == 0 {
                                s.active.remove(&i);
                            }
                        }
                        stream
                            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                            .await
                            .unwrap();
                    });
                }
            });
        }
        let (lazy, hits) = counting_probe().await;
        outbounds.push(json!({"type":"direct","tag":"lazy-leaf"}));
        outbounds.push(
            json!({"type":"loadbalance","tag":"lazy","url":format!("http://{lazy}/"),
            "outbounds":["lazy-leaf"]}),
        );
        let engine = engine(&json!({"log":{"disabled":true},"outbounds":outbounds}).to_string());
        let start = std::time::Instant::now();
        engine.start_inbounds().await.unwrap();
        let elapsed = start.elapsed();
        let lazy_hits = hits.load(std::sync::atomic::Ordering::SeqCst);
        let samples: usize = (0..groups)
            .map(|i| engine.urltest_latencies(&format!("g{i}")).len())
            .sum();
        engine.close_tasks();
        let s = stats.lock().unwrap();
        eprintln!("D05 groups={groups} startup_us={} requests={} samples={samples} peak_groups={} peak_members={} peak_total={} lazy={lazy_hits}",elapsed.as_micros(),s.requests,s.groups,s.members,s.total);
        assert_eq!(lazy_hits, 0);
        assert_eq!(s.requests, groups * 12);
        assert_eq!(samples, groups * 12);
        assert!(s.active.is_empty());
        assert!(s.groups <= 4 && s.members <= 10 && s.total <= 40);
    }
}

#[tokio::test]
async fn selector_persistence_roundtrip_and_atomic_reject() {
    let json = r#"{"outbounds":[
        {"type":"selector","tag":"sel","outbounds":["a","b"],"default":"a"},
        {"type":"direct","tag":"a"},
        {"type":"direct","tag":"b"}],
       "route":{"final":"sel"}}"#;
    let engine = engine(json);
    engine.select("sel", "b").unwrap();
    let saved = engine.selections();
    assert_eq!(saved, HashMap::from([("sel".into(), "b".into())]));

    let engine2 = self::engine(json);
    engine2.restore_selections(saved).unwrap();
    assert_eq!(engine2.selections()["sel"], "b");

    // Illegal restore (unknown group + non-member) applies nothing.
    let bad = HashMap::from([
        ("sel".into(), "a".into()),
        ("nope".into(), "a".into()),
        ("a".into(), "b".into()),
    ]);
    let err = engine2.restore_selections(bad).unwrap_err().to_string();
    assert!(err.contains("unknown outbound: nope"), "{err}");
    assert!(err.contains("a is not a selector"), "{err}");
    assert_eq!(engine2.selections()["sel"], "b");
}

/// Echo server for real-chain dials through groups.
async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

fn target(addr: SocketAddr) -> singbox::Target {
    singbox::Target {
        host: addr.ip().to_string(),
        port: addr.port(),
        network: "tcp".into(),
        inbound: String::new(),
        meta: Default::default(),
    }
}

async fn echo_roundtrip(stream: &mut singbox::BoxStream, payload: &[u8]) -> bool {
    if stream.write_all(payload).await.is_err() {
        return false;
    }
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut got))
        .await
        .map(|r| r.is_ok() && got == payload)
        .unwrap_or(false)
}

#[tokio::test]
async fn all_members_failed_falls_back_to_first_and_interrupts() {
    // Killable probe server: aborting stops accepting.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe = listener.local_addr().unwrap();
    let probe_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    let echo = echo_server().await;
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["dead","direct"],
              "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h",
              "interrupt_exist_connections":true}},
            {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":{dead_port}}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"auto"}}}}"#,
        probe.port()
    );
    let engine = engine(&json);
    engine.urltest_check("auto").await.unwrap();
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("direct"));
    let mut stream = engine.dial(&target(echo)).await.unwrap();
    assert!(echo_roundtrip(&mut stream, b"before").await);

    // Kill the probe target: every member fails, history is
    // deleted, Select returns the first member (official), not
    // the previous selection; the switch interrupts the existing
    // connection (interrupt_exist_connections).
    probe_task.abort();
    for _ in 0..50 {
        if TcpStream::connect(probe).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies.is_empty(), "{latencies:?}");
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("dead"));
    assert!(!echo_roundtrip(&mut stream, b"after").await);
}

#[tokio::test]
async fn urltest_fallback_first_within_max_delay_and_min_over() {
    let probe = probe_server().await;
    let slow = slow_socks_server(Duration::from_millis(150)).await;
    let slower = slow_socks_server(Duration::from_millis(350)).await;
    let make = |members: &str, max_delay: &str| {
        engine(&format!(
            r#"{{"outbounds":[
                {{"type":"urltest","tag":"auto","outbounds":[{members}],
                  "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h",
                  "fallback":{{"enabled":true,"max_delay":"{max_delay}"}}}},
                {{"type":"socks","tag":"slow","server":"127.0.0.1","server_port":{}}},
                {{"type":"socks","tag":"slower","server":"127.0.0.1","server_port":{}}},
                {{"type":"direct","tag":"direct"}}],
               "route":{{"final":"auto"}}}}"#,
            probe.port(),
            slow.port(),
            slower.port()
        ))
    };
    // First member within max_delay wins even though direct is
    // faster (tolerance/current ignored in fallback mode).
    let engine = make(r#""slow","direct""#, "1s");
    engine.urltest_check("auto").await.unwrap();
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("slow"));
    // slow exceeds 10ms, direct is within: direct wins.
    let engine = make(r#""slow","direct""#, "10ms");
    engine.urltest_check("auto").await.unwrap();
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("direct"));
    // Both exceed max_delay: smallest delay wins.
    let engine = make(r#""slower","slow""#, "10ms");
    engine.urltest_check("auto").await.unwrap();
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("slow"));
    // Unknown fallback keys error explicitly.
    let err = option::parse(
        r#"{"outbounds":[{"type":"urltest","tag":"a","outbounds":["direct"],
            "fallback":{"enabled":true,"bogus":1}},
           {"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("bogus"), "{err}");
}

#[tokio::test]
async fn selector_interrupt_exist_connections_semantics() {
    let echo = echo_server().await;
    let make = |interrupt: bool| {
        engine(&format!(
            r#"{{"outbounds":[
                {{"type":"selector","tag":"sel","outbounds":["a","b"],"default":"a",
                  "interrupt_exist_connections":{interrupt}}},
                {{"type":"direct","tag":"a"}},
                {{"type":"direct","tag":"b"}}],
               "route":{{"final":"sel"}}}}"#
        ))
    };
    // interrupt=true: re-selecting the same member keeps the
    // connection, switching interrupts it.
    let engine = make(true);
    let mut stream = engine.dial(&target(echo)).await.unwrap();
    assert!(echo_roundtrip(&mut stream, b"one").await);
    engine.select("sel", "a").unwrap();
    assert!(echo_roundtrip(&mut stream, b"two").await);
    engine.select("sel", "b").unwrap();
    assert!(!echo_roundtrip(&mut stream, b"three").await);
    // New connections use the new selection and work.
    let mut stream = engine.dial(&target(echo)).await.unwrap();
    assert!(echo_roundtrip(&mut stream, b"four").await);

    // interrupt=false: external (routed) connections survive a
    // switch (common/interrupt: external only when flag set).
    let engine = make(false);
    let mut stream = engine.dial(&target(echo)).await.unwrap();
    assert!(echo_roundtrip(&mut stream, b"one").await);
    engine.select("sel", "b").unwrap();
    assert!(echo_roundtrip(&mut stream, b"two").await);
}

#[tokio::test]
async fn loadbalance_health_fields_alive_round_robin() {
    let probe = probe_server().await;
    let echo = echo_server().await;
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"loadbalance","tag":"lb","outbounds":["dead","direct"],
              "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h",
              "ttl":"5m","strategy":"round-robin"}},
            {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":{dead_port}}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"lb"}}}}"#,
        probe.port()
    );
    let engine = engine(&json);
    let latencies = engine.loadbalance_check("lb").await.unwrap();
    assert!(latencies.contains_key("direct"), "{latencies:?}");
    assert!(!latencies.contains_key("dead"), "{latencies:?}");
    // Only the alive member is picked, repeatedly.
    for _ in 0..4 {
        let mut stream = engine.dial(&target(echo)).await.unwrap();
        assert!(echo_roundtrip(&mut stream, b"lb").await);
    }
    // Unknown strategy: SBR error text.
    let err = option::parse(
        r#"{"outbounds":[{"type":"loadbalance","tag":"lb","outbounds":["direct"],
            "strategy":"bogus"},{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("load-balance strategy not found: bogus"),
        "{err}"
    );
    // consistent-hashing / sticky-sessions parse (implemented).
    for strategy in ["consistent-hashing", "sticky-sessions"] {
        option::parse(&format!(
            r#"{{"outbounds":[{{"type":"loadbalance","tag":"lb","outbounds":["direct"],
                "strategy":"{strategy}"}},{{"type":"direct","tag":"direct"}}]}}"#
        ))
        .unwrap();
    }
    let err = option::parse(
        r#"{"outbounds":[{"type":"loadbalance","tag":"lb","outbounds":["direct"],
            "interval":"2h","idle_timeout":"1h"},{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("interval must be less or equal than idle_timeout"),
        "{err}"
    );
}

#[tokio::test]
async fn loadbalance_no_alive_fallback_rotates() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Counting accept-then-close socks members.
    let counting = || async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        (addr, count)
    };
    let (a, count_a) = counting().await;
    let (b, count_b) = counting().await;
    let echo = echo_server().await;
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"loadbalance","tag":"lb","outbounds":["a","b"],
              "url":"http://127.0.0.1:9/","interval":"1h","idle_timeout":"2h"}},
            {{"type":"socks","tag":"a","server":"127.0.0.1","server_port":{}}},
            {{"type":"socks","tag":"b","server":"127.0.0.1","server_port":{}}}] ,
           "route":{{"final":"lb"}}}}"#,
        a.port(),
        b.port()
    );
    let engine = engine(&json);
    let latencies = engine.loadbalance_check("lb").await.unwrap();
    assert!(latencies.is_empty(), "{latencies:?}");
    count_a.store(0, Ordering::SeqCst);
    count_b.store(0, Ordering::SeqCst);
    // No alive member: nextFallback rotates through members.
    for _ in 0..4 {
        assert!(engine.dial(&target(echo)).await.is_err());
    }
    assert_eq!(count_a.load(Ordering::SeqCst), 2);
    assert_eq!(count_b.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn loadbalance_consistent_and_sticky_pin_member() {
    // Two alive direct members are indistinguishable by dial, so
    // use one alive (direct) + one dead: hashing/sticky must
    // still land on the alive member every time (retry/scan),
    // and repeated dials succeed.
    let probe = probe_server().await;
    let echo = echo_server().await;
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    for strategy in ["consistent-hashing", "sticky-sessions"] {
        let json = format!(
            r#"{{"outbounds":[
                {{"type":"loadbalance","tag":"lb","outbounds":["dead","direct"],
                  "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h",
                  "ttl":"5m","strategy":"{strategy}"}},
                {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":{dead_port}}},
                {{"type":"direct","tag":"direct"}}],
               "route":{{"final":"lb"}}}}"#,
            probe.port()
        );
        let engine = engine(&json);
        let latencies = engine.loadbalance_check("lb").await.unwrap();
        assert!(latencies.contains_key("direct"), "{strategy} {latencies:?}");
        for _ in 0..4 {
            let mut stream = engine.dial(&target(echo)).await.unwrap();
            assert!(echo_roundtrip(&mut stream, b"lb").await, "{strategy}");
        }
    }
}

/// Manual URLTest on a selector group probes members instead of
/// erroring "not a urltest group" (libbox URLTest), and delays
/// surface in groups_info for the UI.
#[tokio::test]
async fn urltest_check_selector_group_probes_members() {
    let json = r#"{
      "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
      "outbounds": [
        {"type":"direct","tag":"direct"},
        {"type":"block","tag":"block"},
        {"type":"selector","tag":"sel","outbounds":["direct","block"],"default":"direct"}
      ],
      "route": {"final": "sel"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    engine.start_inbounds().await.unwrap();
    let delays = engine.urltest_check("sel").await.unwrap();
    let groups = engine.groups_info();
    let sel = groups.iter().find(|g| g.tag == "sel").unwrap();
    assert_eq!(sel.delays, delays);
    // Switching members after a probe must not panic/error.
    engine.select("sel", "block").unwrap();
    engine.select("sel", "direct").unwrap();
    assert!(engine.urltest_check("direct").await.is_err());
}

/// Delays backfill incrementally: a fast member shows its delay
/// while slow members are still probing, instead of only after
/// the whole run (the "speed test shows no delays" report).
#[tokio::test]
async fn urltest_delays_backfill_incrementally() {
    let probe = probe_server().await;
    let slow = slow_socks_server(Duration::from_secs(3)).await;
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["direct","slow"],
              "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h"}},
            {{"type":"socks","tag":"slow","server":"127.0.0.1","server_port":{}}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"auto"}}}}"#,
        probe.port(),
        slow.port()
    );
    let engine = engine(&json);
    let checking = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.urltest_check("auto").await })
    };
    // Direct must appear well before the 3s slow member lands.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    loop {
        if engine.urltest_latencies("auto").contains_key("direct") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "direct delay not backfilled incrementally: {:?}",
            engine.urltest_latencies("auto")
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let delays = checking.await.unwrap().unwrap();
    assert!(delays.contains_key("direct"), "{delays:?}");
    assert!(delays.contains_key("slow"), "{delays:?}");
    assert!(delays.values().all(|d| *d >= 1), "{delays:?}");
}

/// Clash group delay (getGroupDelay): every member is probed,
/// the result is a member -> delay map, and history backfills
/// the app group view + clash per-node delays. Regression: the
/// endpoint probed only the selected leaf and returned the
/// single-proxy {"delay": n} shape, so panel group speed tests
/// recorded no delay for any member.
#[tokio::test]
async fn group_delay_check_probes_all_members_and_backfills() {
    let probe = probe_server().await;
    let json = r#"{"outbounds":[
            {"type":"selector","tag":"sel","outbounds":["direct","block"],
              "default":"direct"},
            {"type":"direct","tag":"direct"},
            {"type":"block","tag":"block"}],
           "route":{"final":"sel"}}"#
        .to_string();
    let engine = engine(&json);
    let delays = engine
        .group_delay_check(
            "sel",
            &format!("http://127.0.0.1:{}/", probe.port()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(delays.contains_key("direct"), "{delays:?}");
    assert!(!delays.contains_key("block"), "{delays:?}");
    let groups = engine.groups_info();
    let sel = groups.iter().find(|g| g.tag == "sel").unwrap();
    assert_eq!(sel.delays, delays);
    assert_eq!(engine.manual_delays("__clash__"), delays);
    assert!(engine
        .group_delay_check("direct", "http://127.0.0.1/", Duration::from_secs(1))
        .await
        .is_err());
}

#[tokio::test]
async fn nested_groups_recurse() {
    // urlTestBatch.test recursion: outer urltest contains an
    // inner urltest group and a selector group; checking the
    // outer must probe the inner groups' leaves, update the
    // inner selection, and report group delays — not just
    // probe the currently selected leaf of each.
    let probe = probe_server().await;
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"outer","outbounds":["inner","sel"],
              "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h"}},
            {{"type":"urltest","tag":"inner","outbounds":["dead","direct"],
              "url":"http://127.0.0.1:{}/","interval":"1h","idle_timeout":"2h"}},
            {{"type":"selector","tag":"sel","outbounds":["dead2","direct"],
              "default":"direct"}},
            {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":{dead_port}}},
            {{"type":"socks","tag":"dead2","server":"127.0.0.1","server_port":{dead_port}}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"outer"}}}}"#,
        probe.port(),
        probe.port()
    );
    let engine = engine(&json);
    let latencies = engine.urltest_check("outer").await.unwrap();
    // Inner group delay = its selected (alive) leaf; selector
    // delay = its selected member.
    assert!(latencies.contains_key("inner"), "{latencies:?}");
    assert!(latencies.contains_key("sel"), "{latencies:?}");
    assert_eq!(engine.urltest_selected("inner").as_deref(), Some("direct"));
    let inner = engine.urltest_latencies("inner");
    assert!(inner.contains_key("direct"), "{inner:?}");
    assert!(!inner.contains_key("dead"), "{inner:?}");
    assert!(engine.urltest_selected("outer").is_some());
}

/// Front HTTP CONNECT proxy that EOFs when more than 10 CONNECTs
/// are in flight at once (a domestic front proxy with a small
/// concurrent-connection budget): each accepted CONNECT is held
/// briefly before the 200 reply so concurrency is observable.
async fn limited_front_proxy() -> SocketAddr {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let in_flight = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let in_flight = in_flight.clone();
            tokio::spawn(async move {
                // Read CONNECT head.
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let target = head
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::time::sleep(Duration::from_millis(150)).await;
                if now > 10 {
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    return; // EOF, like an overloaded front proxy
                }
                let Ok(mut upstream) = TcpStream::connect(&target).await else {
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    return;
                };
                if stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    return;
                }
                // Release the CONNECT slot once established: the
                // budget being modelled is concurrent handshakes.
                in_flight.fetch_sub(1, Ordering::SeqCst);
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn detour_probes_use_flat_batch_concurrency() {
    // Official urlTestBatch concurrency is a flat 10 per batch
    // with no per-detour gate and no engine-wide gate: 12
    // detour members through one front proxy probe 10-wide
    // (front holds each CONNECT 150ms), finishing in about
    // two waves instead of the six waves a detour gate of 2
    // would take.
    let probe = probe_server().await;
    let socks = slow_socks_server(Duration::ZERO).await;
    let front = limited_front_proxy().await;
    let members: Vec<String> = (0..12).map(|i| format!("n{i}")).collect();
    let member_json: Vec<String> = members
        .iter()
        .map(|m| {
            format!(
                r#"{{"type":"socks","tag":"{m}","server":"127.0.0.1","server_port":{},"detour":"front"}}"#,
                socks.port()
            )
        })
        .collect();
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":{:?},
              "url":"http://127.0.0.1:{}/generate_204","interval":"1h","idle_timeout":"2h"}},
            {},
            {{"type":"http","tag":"front","server":"127.0.0.1","server_port":{}}}],
           "route":{{"final":"auto"}}}}"#,
        members,
        probe.port(),
        member_json.join(","),
        front.port()
    );
    let engine = engine(&json);
    let started = std::time::Instant::now();
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert_eq!(
        latencies.len(),
        members.len(),
        "all detour members must probe ok: {latencies:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(700),
        "flat batch of 10 expected, took {:?}",
        started.elapsed()
    );
}

// ---- HTTPS probe integration (local CA) ----
//
// Official common/urltest uses Go http.Transport +
// TLSClientConfig; ours is dial_leaf + tls_wrap + hand-built
// HEAD. These tests pin the observable equivalence that
// matters: HTTPS HEAD through direct/SOCKS/Shadowsocks/
// AnyTLS/Vision members, TLS 1.2 and 1.3 inner, 204/301/
// close/delay responses, verified against a local CA in the
// top-level certificate store (not insecure).

struct TestCa {
    ca_pem: String,
    leaf_der: Vec<u8>,
    leaf_key_der: Vec<u8>,
}

fn test_ca() -> TestCa {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "URLTest Local CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    TestCa {
        ca_pem: ca_cert.pem(),
        leaf_der: leaf.der().to_vec(),
        leaf_key_der: leaf_key.serialize_der(),
    }
}

#[derive(Clone, Copy)]
enum HttpsBehavior {
    Status(&'static str),
    CloseNoResponse,
    DelayThenStatus(Duration, &'static str),
}

/// HTTPS HEAD target with a chosen inner TLS version and
/// response behavior. Records request lines it receives.
async fn https_probe_server(
    ca: &TestCa,
    tls12_only: bool,
    behavior: HttpsBehavior,
) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(ca.leaf_der.clone())],
        rustls::pki_types::PrivateKeyDer::try_from(ca.leaf_key_der.clone()).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = requests.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                // Read the full request head before answering:
                // proves the HEAD (incl. flush) actually left
                // the probe, through every member type.
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                match behavior {
                    HttpsBehavior::Status(status) => {
                        let _ = tls
                            .write_all(
                                format!(
                                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                                .as_bytes(),
                            )
                            .await;
                        let _ = tls.flush().await;
                    }
                    HttpsBehavior::CloseNoResponse => {}
                    HttpsBehavior::DelayThenStatus(delay, status) => {
                        tokio::time::sleep(delay).await;
                        let _ = tls
                            .write_all(
                                format!(
                                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                                .as_bytes(),
                            )
                            .await;
                        let _ = tls.flush().await;
                    }
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, requests)
}

fn pem_lines_json(pem: &str) -> String {
    serde_json::to_string(&pem.lines().collect::<Vec<_>>()).unwrap()
}

/// Engine with local-CA trust + SS/AnyTLS/Vision inbounds as
/// member servers; returns engine and inbound ports.
async fn https_probe_engine(ca: &TestCa, url: &str, socks_port: u16) -> Arc<Engine> {
    let inbound_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_json = pem_lines_json(&inbound_cert.cert.pem());
    let key_json = pem_lines_json(&inbound_cert.key_pair.serialize_pem());
    let tls_in = format!(
        r#"{{"enabled":true,"server_name":"localhost","certificate":{cert_json},"key":{key_json}}}"#
    );
    // Ports are assigned by start_inbounds, so build the
    // config in two passes: first learn ports from a server
    // engine, then the probing engine points at them.
    let server_json = format!(
        r#"{{"inbounds":[
            {{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","listen_port":0,
              "network":["tcp"],"method":"aes-128-gcm","password":"secret"}},
            {{"type":"anytls","tag":"anytls-in","listen":"127.0.0.1","listen_port":0,
              "users":[{{"name":"alice","password":"secret"}}],"tls":{tls_in}}},
            {{"type":"vless","tag":"vision-in","listen":"127.0.0.1","listen_port":0,
              "users":[{{"name":"alice","uuid":"123e4567-e89b-12d3-a456-426614174000","flow":"xtls-rprx-vision"}}],
              "tls":{tls_in}}}],
           "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    );
    let server = engine(&server_json);
    let addrs = server.start_inbounds().await.unwrap();
    // Leak the server engine for the test duration: dropping
    // it would close the member inbounds.
    std::mem::forget(server);
    let json = format!(
        r#"{{"certificate":{{"certificate":[{}]}},
           "outbounds":[
            {{"type":"urltest","tag":"auto",
              "outbounds":["direct","socks","ss","anytls","vision"],
              "url":"{url}","interval":"1h","idle_timeout":"2h"}},
            {{"type":"direct","tag":"direct"}},
            {{"type":"socks","tag":"socks","server":"127.0.0.1","server_port":{socks_port}}},
            {{"type":"shadowsocks","tag":"ss","server":"127.0.0.1","server_port":{},
              "method":"aes-128-gcm","password":"secret"}},
            {{"type":"anytls","tag":"anytls","server":"127.0.0.1","server_port":{},
              "password":"secret","tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}},
            {{"type":"vless","tag":"vision","server":"127.0.0.1","server_port":{},
              "uuid":"123e4567-e89b-12d3-a456-426614174000","flow":"xtls-rprx-vision",
              "tls":{{"enabled":true,"server_name":"localhost","insecure":true}}}}],
           "route":{{"final":"auto"}}}}"#,
        serde_json::to_string(&ca.ca_pem).unwrap(),
        addrs["ss-in"].port(),
        addrs["anytls-in"].port(),
        addrs["vision-in"].port()
    );
    engine(&json)
}

#[tokio::test]
async fn https_probe_all_member_types_tls13_204() {
    let ca = test_ca();
    let (target, requests) =
        https_probe_server(&ca, false, HttpsBehavior::Status("204 No Content")).await;
    let socks = slow_socks_server(Duration::ZERO).await;
    let engine = https_probe_engine(
        &ca,
        &format!("https://localhost:{}/generate_204", target.port()),
        socks.port(),
    )
    .await;
    let latencies = engine.urltest_check("auto").await.unwrap();
    for member in ["direct", "socks", "ss", "anytls", "vision"] {
        assert!(
            latencies.contains_key(member),
            "{member} https probe failed: {latencies:?}"
        );
    }
    // Every member's HEAD really arrived, well-formed.
    let requests = requests.lock().unwrap();
    assert!(requests.len() >= 5, "requests: {requests:?}");
    assert!(
        requests
            .iter()
            .all(|r| r.starts_with("HEAD /generate_204 HTTP/1.1\r\n")),
        "requests: {requests:?}"
    );
}

#[tokio::test]
async fn https_probe_tls12_301_delay_and_close() {
    let ca = test_ca();
    let socks = slow_socks_server(Duration::ZERO).await;
    // TLS 1.2 inner + 301 (any status counts, not followed).
    let (target, _) =
        https_probe_server(&ca, true, HttpsBehavior::Status("301 Moved Permanently")).await;
    let engine = https_probe_engine(
        &ca,
        &format!("https://localhost:{}/generate_204", target.port()),
        socks.port(),
    )
    .await;
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert_eq!(latencies.len(), 5, "tls12/301: {latencies:?}");
    // Delayed response still succeeds and counts the delay.
    let (target, _) = https_probe_server(
        &ca,
        false,
        HttpsBehavior::DelayThenStatus(Duration::from_millis(300), "204 No Content"),
    )
    .await;
    let engine = https_probe_engine(
        &ca,
        &format!("https://localhost:{}/generate_204", target.port()),
        socks.port(),
    )
    .await;
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert_eq!(latencies.len(), 5, "delay: {latencies:?}");
    assert!(
        latencies.values().all(|d| *d >= 250),
        "delay counted: {latencies:?}"
    );
    // Close without a response head: every member fails
    // (head-read), none is marked alive.
    let (target, _) = https_probe_server(&ca, false, HttpsBehavior::CloseNoResponse).await;
    let engine = https_probe_engine(
        &ca,
        &format!("https://localhost:{}/generate_204", target.port()),
        socks.port(),
    )
    .await;
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies.is_empty(), "close: {latencies:?}");
}

/// A3: interface switch (route/router.go ResetNetwork =
/// connection.CloseAll + InterfaceUpdated +
/// outbound.CheckOutbounds(true)): tracked connections are
/// closed and urltest groups force-recheck even with fresh
/// history; a second switch during an in-flight recheck is
/// not lost to the checking conflict.
#[tokio::test]
async fn reset_network_closes_connections_and_forces_urltest() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Counting, delayed probe target.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe = listener.local_addr().unwrap();
    let probes = Arc::new(AtomicUsize::new(0));
    {
        let probes = probes.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let probes = probes.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    probes.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
    }
    // Echo target for a tracked connection.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["direct"],
              "url":"http://127.0.0.1:{}/generate_204","interval":"1h","idle_timeout":"2h"}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"auto"}}}}"#,
        probe.port()
    );
    let engine = engine(&json);
    engine.urltest_check("auto").await.unwrap();
    let baseline = probes.load(Ordering::SeqCst);
    assert!(baseline >= 1, "initial probe ran");

    let target = singbox::Target {
        host: echo.ip().to_string(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let mut stream = engine.dial(&target).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");

    // Interface switch: forced recheck starts (400ms probe
    // in flight), then a second switch lands mid-recheck.
    engine.reset_network();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while probes.load(Ordering::SeqCst) < baseline + 1 {
        assert!(
            std::time::Instant::now() < deadline,
            "first forced recheck never probed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    engine.reset_network();

    // Old connection is closed: further writes fail.
    assert!(
        stream.write_all(b"ping").await.is_err(),
        "reset_network must close tracked connections"
    );

    // Both switches produce a forced recheck despite the 1h
    // interval / fresh history and the checking conflict.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while probes.load(Ordering::SeqCst) < baseline + 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "forced rechecks lost: probes={} baseline={baseline}",
            probes.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A5: a dial failure through a urltest group deletes the
/// leaf's history and reselects (route/conn.go
/// deleteURLTestHistory + protocol/group/urltest.go
/// DialContext: DeleteURLTestHistory(RealTag) +
/// PerformUpdateCheck on non-closed/canceled errors).
#[tokio::test]
async fn dial_failure_deletes_history_and_reselects() {
    let probe = probe_server().await;
    // Killable SOCKS5 member: probes fine, then dies.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = listener.local_addr().unwrap();
    let socks_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = [0u8; 3];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 4];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let _ = stream.read_exact(&mut ip).await;
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = stream.read_exact(&mut len).await;
                        let mut name = vec![0u8; len[0] as usize];
                        let _ = stream.read_exact(&mut name).await;
                        String::from_utf8_lossy(&name).into_owned()
                    }
                    _ => return,
                };
                let mut port = [0u8; 2];
                let _ = stream.read_exact(&mut port).await;
                let Ok(mut upstream) =
                    TcpStream::connect((host.as_str(), u16::from_be_bytes(port))).await
                else {
                    return;
                };
                let _ = stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["socks","direct"],
              "url":"http://127.0.0.1:{}/generate_204","interval":"1h","idle_timeout":"2h"}},
            {{"type":"socks","tag":"socks","server":"127.0.0.1","server_port":{}}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"auto"}}}}"#,
        probe.port(),
        socks_addr.port()
    );
    let engine = engine(&json);
    let latencies = engine.urltest_check("auto").await.unwrap();
    assert!(latencies.contains_key("socks"), "{latencies:?}");
    assert!(latencies.contains_key("direct"), "{latencies:?}");
    assert_eq!(engine.urltest_selected("auto").as_deref(), Some("socks"));

    // Member dies after the probe; the next routed dial fails.
    socks_task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let target = singbox::Target {
        host: "127.0.0.1".into(),
        port: probe.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    assert!(engine.dial(&target).await.is_err(), "dial via dead member");
    // History deleted + reselected to the surviving member.
    assert_eq!(
        engine.urltest_selected("auto").as_deref(),
        Some("direct"),
        "dial failure must reselect"
    );
    assert!(
        !engine.urltest_latencies("auto").contains_key("socks"),
        "dial failure must delete history/latency: {:?}",
        engine.urltest_latencies("auto")
    );
    // And the next dial rides the reselected member.
    let mut stream = engine.dial(&target).await.unwrap();
    stream
        .write_all(b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert!(n > 0);
}

async fn counting_probe() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if buf[..n].starts_with(b"HEAD") {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    (addr, count)
}

/// A6: Touch is per-group (protocol/group/urltest.go
/// DialContext/ListenPacket/AttachConnection Touch only
/// their own group). D05 PostStart probes URLTest groups,
/// while it still starts no ticker and leaves LoadBalance's
/// first-use behavior unchanged.
/// Traffic through one group must not keep another
/// group's idle_timeout from expiring.
#[tokio::test]
async fn touch_only_touches_dialed_group() {
    use std::sync::atomic::Ordering;
    let (probe1, count1) = counting_probe().await;
    let (probe2, count2) = counting_probe().await;
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto1","outbounds":["direct"],
              "url":"http://127.0.0.1:{}/","interval":"250ms","idle_timeout":"750ms"}},
            {{"type":"urltest","tag":"auto2","outbounds":["direct"],
              "url":"http://127.0.0.1:{}/","interval":"250ms","idle_timeout":"750ms"}},
            {{"type":"direct","tag":"direct"}}],
           "route":{{"final":"auto1"}}}}"#,
        probe1.port(),
        probe2.port()
    );
    let engine = engine(&json);
    engine.start_inbounds().await.unwrap();
    // D05: startup waits for the bounded URLTest fan-out, so both
    // groups have an initial sample before the first dial.
    let baseline1 = count1.load(Ordering::SeqCst);
    let baseline2 = count2.load(Ordering::SeqCst);
    assert!(baseline1 >= 1, "startup probe auto1");
    assert!(baseline2 >= 1, "startup probe auto2");
    tokio::time::sleep(Duration::from_millis(600)).await;
    // Keep dialing through auto1 only, well past auto2's
    // idle_timeout: auto1 keeps rechecking, auto2 must not.
    let target = singbox::Target {
        host: "127.0.0.1".into(),
        port: probe1.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    for _ in 0..10 {
        let mut stream = engine.dial(&target).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let _ = stream.read(&mut buf).await.unwrap();
        drop(stream);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        count1.load(Ordering::SeqCst) >= 3,
        "dialed group keeps rechecking: {}",
        count1.load(Ordering::SeqCst)
    );
    assert_eq!(
        count2.load(Ordering::SeqCst),
        baseline2,
        "undialed group must not start a ticker, probes={}",
        count2.load(Ordering::SeqCst)
    );
    engine.close_tasks();
}

// Run explicitly: the default 3 minute interval is part of this contract.
#[tokio::test]
#[ignore = "two real default probe intervals; run in the idle power audit"]
async fn demand_probe_parks_then_refreshes_on_real_dial() {
    use std::sync::atomic::Ordering;
    let (probe, count) = counting_probe().await;
    let json = format!(
        r#"{{"outbounds":[
            {{"type":"urltest","tag":"auto","outbounds":["direct"],"url":"http://{probe}/"}},
            {{"type":"direct","tag":"direct"}}],"route":{{"final":"auto"}}}}"#
    );
    let engine = engine(&json);
    engine.start_inbounds().await.unwrap();
    let startup = count.load(Ordering::SeqCst);
    assert_eq!(startup, 1);
    let target = singbox::Target {
        host: "127.0.0.1".into(),
        port: probe.port(),
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    drop(engine.dial(&target).await.unwrap());
    tokio::time::sleep(Duration::from_secs(170)).await;
    assert_eq!(count.load(Ordering::SeqCst), startup);
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(count.load(Ordering::SeqCst), startup + 1);
    tokio::time::sleep(Duration::from_secs(185)).await;
    assert_eq!(count.load(Ordering::SeqCst), startup + 1);
    drop(engine.dial(&target).await.unwrap());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(count.load(Ordering::SeqCst), startup + 2);
}
