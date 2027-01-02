use common::{msg, Target};
use dns::*;
use engine::Engine;
use option::DnsServerKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---- stage-1 batch 3+4: group race (D6), action/global
// strategy on raw exchanges (D7/D8), dual-family Lookup
// (D9), race/speculative (D12) ----

struct FakeDns {
    reply_ready: Arc<std::sync::atomic::AtomicBool>,
    port: u16,
    count: Arc<std::sync::atomic::AtomicUsize>,
    first: Arc<Mutex<Option<Instant>>>,
}

impl FakeDns {
    fn count(&self) -> usize {
        self.count.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn first_after(&self, start: Instant) -> Option<Duration> {
        self.first
            .lock()
            .unwrap()
            .map(|first| first.duration_since(start))
    }
}

/// Loopback UDP DNS responder: per-qtype delay, fixed
/// rcode, one A/AAAA answer (or HTTPS hints), or garbage.
async fn fake_dns(
    delay_ms: u64,
    delay6_ms: u64,
    rcode: u16,
    ip: Option<&str>,
    garbage: bool,
) -> FakeDns {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = socket.local_addr().unwrap().port();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first = Arc::new(Mutex::new(None));
    let reply_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_ready = reply_ready.clone();
    let task_socket = socket.clone();
    let task_count = count.clone();
    let task_first = first.clone();
    let ip = ip.map(str::to_string);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, src)) = task_socket.recv_from(&mut buf).await else {
                return;
            };
            task_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            {
                let mut first = task_first.lock().unwrap();
                if first.is_none() {
                    *first = Some(Instant::now());
                }
            }
            let Ok(query) = Message::decode(&buf[..n]) else {
                continue;
            };
            let ready = task_ready.clone();
            let socket = task_socket.clone();
            let ip = ip.clone();
            tokio::spawn(async move {
                let qtype = query.questions.first().map_or(0, |q| q.qtype);
                let delay = if qtype == TYPE_AAAA {
                    delay6_ms
                } else {
                    delay_ms
                };
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                ready.store(true, std::sync::atomic::Ordering::SeqCst);
                if garbage {
                    let _ = socket.send_to(&[0xff, 0xff, 0xff], src).await;
                    return;
                }
                let mut resp = query.response_to(rcode);
                if rcode == 0 {
                    if let Some(question) = query.questions.first() {
                        match (qtype, ip.as_deref()) {
                            (TYPE_A, Some(ip)) => {
                                if let Ok(IpAddr::V4(v4)) = ip.parse::<IpAddr>() {
                                    resp.answers.push(Record::a(&question.name, 300, v4));
                                }
                            }
                            (TYPE_AAAA, _) => {
                                resp.answers.push(Record::aaaa(
                                    &question.name,
                                    300,
                                    Ipv6Addr::LOCALHOST,
                                ));
                            }
                            (TYPE_HTTPS, _) => {
                                // priority 1, target ".",
                                // ipv4hint + ipv6hint.
                                let mut rdata = vec![0, 1, 0];
                                rdata.extend_from_slice(&[0, 4, 0, 4, 192, 0, 2, 1]);
                                rdata.extend_from_slice(&[0, 6, 0, 16]);
                                rdata.extend_from_slice(&[0u8; 15]);
                                rdata.push(1);
                                resp.answers.push(Record {
                                    name: question.name.clone(),
                                    rtype: TYPE_HTTPS,
                                    class: 1,
                                    ttl: 300,
                                    rdata,
                                });
                            }
                            _ => {}
                        }
                    }
                }
                let _ = socket.send_to(&resp.encode(), src).await;
            });
        }
    });
    FakeDns {
        port,
        count,
        first,
        reply_ready,
    }
}

fn udp_server(tag: &str, port: u16) -> String {
    format!(r#"{{"type":"udp","tag":"{tag}","server":"127.0.0.1","server_port":{port}}}"#)
}

fn dns_engine(servers: &[String], final_tag: &str, rules: &str, extra: &str) -> Arc<Engine> {
    let config = format!(
        r#"{{"dns":{{"servers":[{}],"final":"{final_tag}","disable_cache":true{extra},"rules":{rules}}}}}"#,
        servers.join(",")
    );
    Engine::new(option::parse(&config).unwrap())
}

fn answer_ip(resp: &Message) -> Option<IpAddr> {
    resp.answers.iter().find_map(|record| record.ip())
}

#[tokio::test]
async fn group_races_members_first_success_wins() {
    // D6: concurrent members, fastest success commits
    // without waiting for the slow member.
    let slow = fake_dns(300, 300, 0, Some("192.0.2.1"), false).await;
    let fast = fake_dns(20, 20, 0, Some("192.0.2.2"), false).await;
    let engine = dns_engine(
        &[
            udp_server("slow", slow.port),
            udp_server("fast", fast.port),
            r#"{"type":"group","tag":"g","servers":["slow","fast"]}"#.into(),
        ],
        "g",
        "[]",
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(slow.count(), 1);
    assert_eq!(fast.count(), 1);
}

#[tokio::test]
async fn group_all_fail_returns_first_error_and_self_reference_refused() {
    // D6: first error by completion order, and a
    // self-referencing group (bypassing validation) fails
    // instead of recursing forever.
    let bad_fast = fake_dns(10, 10, 0, None, true).await;
    let bad_slow = fake_dns(150, 150, 0, None, true).await;
    let engine = dns_engine(
        &[
            udp_server("bad1", bad_fast.port),
            udp_server("bad2", bad_slow.port),
            r#"{"type":"group","tag":"g","servers":["bad1","bad2"]}"#.into(),
        ],
        "g",
        "[]",
        "",
    );
    let start = Instant::now();
    let err = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap_err()
        .to_string();
    assert!(!err.is_empty());
    assert!(
        start.elapsed() >= Duration::from_millis(140),
        "{:?}",
        start.elapsed()
    );

    let mut options = option::Options::default();
    options.dns.servers = vec![option::DnsServer {
        tag: "g".into(),
        kind: DnsServerKind::Group {
            servers: vec!["g".into()],
        },
    }];
    options.dns.final_server = Some("g".into());
    let engine = Engine::new(options);
    let err = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("group cannot contain another group: g"),
        "{err}"
    );
}

#[tokio::test]
async fn group_all_fail_error_is_first_completed_not_config_order() {
    // Reverse delay: the config-first member fails slowly
    // (garbage response after 200ms), the config-second
    // member fails fast (TCP connect refused). The returned
    // error must be the fast member's, by completion order.
    let slow_garbage = fake_dns(200, 200, 0, None, true).await;
    let closed_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let engine = dns_engine(
        &[
            udp_server("slow", slow_garbage.port),
            format!(
                r#"{{"type":"tcp","tag":"fast","server":"127.0.0.1","server_port":{closed_port}}}"#
            ),
            r#"{"type":"group","tag":"g","servers":["slow","fast"]}"#.into(),
        ],
        "g",
        "[]",
        "",
    );
    let err = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("refused") || err.contains("connect"),
        "expected fast member error, got: {err}"
    );
}

#[tokio::test]
async fn pending_exchange_completion_order_survives_same_round_scan() {
    // Both members finish before either is scanned again
    // (executor delay): polling in config order (slow
    // first) must not rewrite completion order.
    let mut slow = PendingExchange::launched(Box::pin(async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        Err(msg("slow error"))
    }));
    let mut fast = PendingExchange::launched(Box::pin(async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Err(msg("fast error"))
    }));
    // Register wakers, then let both complete unscanned.
    poll_exchanges_once([&mut slow, &mut fast]).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    poll_exchanges_once([&mut slow, &mut fast]).await;
    assert!(slow.is_ready() && fast.is_ready());
    assert!(
        fast.completion_key() < slow.completion_key(),
        "fast {:?} vs slow {:?}",
        fast.completion_key(),
        slow.completion_key()
    );
}

#[tokio::test]
async fn strategy_applies_to_raw_exchange() {
    // D7/D8: global ipv4_only rejects AAAA with empty
    // success before the transport, and strips the HTTPS
    // ipv6hint; a route-options action strategy does the
    // same per-rule.
    let server = fake_dns(0, 0, 0, Some("192.0.2.1"), false).await;
    let engine = dns_engine(
        &[udp_server("x", server.port)],
        "x",
        "[]",
        r#","strategy":"ipv4_only""#,
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "example.org", TYPE_AAAA), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 0);
    assert!(resp.answers.is_empty());
    assert_eq!(server.count(), 0);
    let resp = engine
        .dns_exchange(&Message::query(1, "example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
    let resp = engine
        .dns_exchange(&Message::query(1, "example.org", TYPE_HTTPS), "test")
        .await
        .unwrap();
    assert_eq!(
        record_addresses(&resp.answers[0]),
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );

    let engine = dns_engine(
        &[udp_server("x", server.port)],
        "x",
        r#"[{"action":"route-options","strategy":"ipv6_only"},{"server":"x"}]"#,
        "",
    );
    let before = server.count();
    let resp = engine
        .dns_exchange(&Message::query(1, "example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert!(resp.answers.is_empty());
    assert_eq!(server.count(), before);
    let resp = engine
        .dns_exchange(&Message::query(1, "example.org", TYPE_HTTPS), "test")
        .await
        .unwrap();
    assert_eq!(
        record_addresses(&resp.answers[0]),
        vec!["::1".parse::<IpAddr>().unwrap()]
    );
}

#[tokio::test]
async fn lookup_waits_for_both_families() {
    // D9: no grace window; the slow AAAA family is waited
    // for and prefer_ipv6 orders it first.
    let server = fake_dns(10, 250, 0, Some("192.0.2.1"), false).await;
    let engine = dns_engine(&[udp_server("x", server.port)], "x", "[]", "");
    let start = Instant::now();
    let addrs = engine
        .resolve_domain("example.org", None, Some("prefer_ipv6"), "test", true)
        .await
        .unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(240),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(
        addrs,
        vec![
            "::1".parse::<IpAddr>().unwrap(),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        ]
    );
}

#[tokio::test]
async fn race_fastest_wins_ordered_waits() {
    // D12: race commits the first matching bound
    // response; without race, rule order decides.
    let slow = fake_dns(300, 300, 0, Some("192.0.2.1"), false).await;
    let fast = fake_dns(20, 20, 0, Some("192.0.2.2"), false).await;
    let servers = [udp_server("x", slow.port), udp_server("y", fast.port)];
    let engine = dns_engine(
        &servers,
        "x",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"action":"evaluate","server":"y","tag":"y"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
            {"match_response":"y","response_rcode":"NOERROR","action":"respond","race":true}]"#,
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "{:?}",
        start.elapsed()
    );

    let engine = dns_engine(
        &servers,
        "x",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"action":"evaluate","server":"y","tag":"y"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond"},
            {"match_response":"y","response_rcode":"NOERROR","action":"respond"}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
}

#[tokio::test]
async fn evaluate_parallel_and_failed_primary_falls_through() {
    // D12: both evaluates launch in parallel; a failed
    // primary bound response does not match, the
    // secondary respond wins.
    let bad = fake_dns(200, 200, 0, None, true).await;
    let good = fake_dns(20, 20, 0, Some("192.0.2.2"), false).await;
    let engine = dns_engine(
        &[udp_server("x", bad.port), udp_server("y", good.port)],
        "y",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"action":"evaluate","server":"y","tag":"y"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond"},
            {"match_response":"y","response_rcode":"NOERROR","action":"respond"}]"#,
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));
    // y was queried long before x failed at 200ms.
    assert!(
        good.first_after(start).unwrap() < Duration::from_millis(100),
        "{:?}",
        good.first_after(start)
    );
}

#[tokio::test]
async fn race_barrier_and_speculative_route() {
    // D12: a pending race rule holds back the default
    // route; a speculative route launches during the
    // drain but only commits after the race misses.
    let miss = fake_dns(200, 200, 3, None, false).await;
    let fin = fake_dns(10, 10, 0, Some("192.0.2.9"), false).await;
    let servers = [udp_server("x", miss.port), udp_server("final", fin.port)];
    let engine = dns_engine(
        &servers,
        "final",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true}]"#,
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
    assert!(
        fin.first_after(start).unwrap() >= Duration::from_millis(190),
        "{:?}",
        fin.first_after(start)
    );

    let miss = fake_dns(200, 200, 3, None, false).await;
    let fin = fake_dns(10, 10, 0, Some("192.0.2.9"), false).await;
    let servers = [udp_server("x", miss.port), udp_server("final", fin.port)];
    let engine = dns_engine(
        &servers,
        "final",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
            {"server":"final","speculative":true}]"#,
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
    assert!(
        fin.first_after(start).unwrap() < Duration::from_millis(100),
        "{:?}",
        fin.first_after(start)
    );
    assert!(
        start.elapsed() >= Duration::from_millis(190),
        "{:?}",
        start.elapsed()
    );

    // Race hit: the speculative route still launched, but
    // the race response commits.
    let hit = fake_dns(150, 150, 0, Some("192.0.2.1"), false).await;
    let fin = fake_dns(10, 10, 0, Some("192.0.2.9"), false).await;
    let servers = [udp_server("x", hit.port), udp_server("final", fin.port)];
    let engine = dns_engine(
        &servers,
        "final",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
            {"server":"final","speculative":true}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
    assert_eq!(fin.count(), 1);
}

#[tokio::test]
async fn non_race_commit_waits_for_pending_race() {
    // D12: a matched non-race respond must not commit
    // while an earlier race rule is still pending.
    let hit = fake_dns(200, 200, 0, Some("192.0.2.1"), false).await;
    let fast = fake_dns(10, 10, 0, Some("192.0.2.2"), false).await;
    let engine = dns_engine(
        &[udp_server("x", hit.port), udp_server("y", fast.port)],
        "x",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"action":"evaluate","server":"y","tag":"y"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
            {"match_response":"y","response_rcode":"NOERROR","action":"respond"}]"#,
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
    assert!(
        start.elapsed() >= Duration::from_millis(190),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn match_response_address_conditions() {
    // D12: ip_cidr / ip_accept_any / response_answer
    // match against the bound response.
    let server = fake_dns(0, 0, 0, Some("192.0.2.1"), false).await;
    let fin = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
    let servers = [udp_server("x", server.port), udp_server("final", fin.port)];
    let engine = dns_engine(
        &servers,
        "final",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"match_response":"x","ip_cidr":["192.0.2.0/24"],"ip_accept_any":true,
             "response_answer":["race.example.org. 300 IN A 192.0.2.1"],
             "server":"final"},
            {"match_response":"x","action":"respond"}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));

    let engine = dns_engine(
        &servers,
        "final",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"match_response":"x","ip_cidr":["10.0.0.0/8"],"server":"final"},
            {"match_response":"x","action":"respond"}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
}

#[tokio::test]
async fn logical_race_and_predefined_cname_race() {
    // D12: logical race judged once all bound responses
    // arrived; race predefined follows its CNAME. The
    // logical action is predefined, not respond: official
    // validateLegacyDNSModeDisabledRuleTree rejects a
    // logical respond binding a sub-rule match_response
    // tag (the official runtime race test builds rules
    // directly and bypasses that validation).
    let anon = fake_dns(150, 150, 0, Some("192.0.2.1"), false).await;
    let fast = fake_dns(10, 10, 0, Some("192.0.2.2"), false).await;
    let slow = fake_dns(400, 400, 0, Some("192.0.2.3"), false).await;
    let engine = dns_engine(
        &[
            udp_server("x", anon.port),
            udp_server("y", fast.port),
            udp_server("z", slow.port),
        ],
        "x",
        r#"[{"action":"evaluate","server":"x"},
            {"action":"evaluate","server":"y","tag":"y"},
            {"action":"evaluate","server":"z","tag":"z"},
            {"type":"logical","mode":"and",
             "rules":[{"match_response":true,"response_rcode":0},
                      {"match_response":"y","response_rcode":0}],
             "action":"predefined","race":true,
             "answer":["race.example.org. 300 IN A 192.0.2.1"]},
            {"match_response":"z","response_rcode":0,"action":"respond","race":true}]"#,
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
    // Judged only once the anonymous (150ms) bound
    // response arrived, still ahead of z (400ms).
    assert!(
        start.elapsed() >= Duration::from_millis(140),
        "{:?}",
        start.elapsed()
    );
    assert!(
        start.elapsed() < Duration::from_millis(300),
        "{:?}",
        start.elapsed()
    );

    let hit = fake_dns(20, 20, 0, Some("192.0.2.1"), false).await;
    let fin = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
    let engine = dns_engine(
        &[udp_server("x", hit.port), udp_server("final", fin.port)],
        "final",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"domain":["race.example.org"],"match_response":"x",
             "action":"predefined","race":true,
             "answer":["race.example.org. 300 IN CNAME target.example.org."]},
            {"server":"final"}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(resp.answers.len(), 2, "{resp:?}");
    assert_eq!(resp.answers[0].rtype, TYPE_CNAME);
    assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
}
#[tokio::test]
async fn speculative_evaluate_and_binding_route_launch_during_race() {
    // D12: speculative evaluate launches while a race
    // decision is pending (a plain evaluate would drain
    // first); a speculative route bound to a ready
    // response launches ahead of the drain too.
    let miss = fake_dns(200, 200, 3, None, false).await;
    let fast = fake_dns(10, 10, 0, Some("192.0.2.2"), false).await;
    let engine = dns_engine(
        &[udp_server("x", miss.port), udp_server("y", fast.port)],
        "y",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
            {"action":"evaluate","server":"y","tag":"y","speculative":true},
            {"match_response":"y","response_rcode":"NOERROR","action":"respond"}]"#,
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));
    assert!(
        fast.first_after(start).unwrap() < Duration::from_millis(100),
        "{:?}",
        fast.first_after(start)
    );
    assert!(
        start.elapsed() >= Duration::from_millis(190),
        "{:?}",
        start.elapsed()
    );

    let miss = fake_dns(200, 200, 3, None, false).await;
    let fast = fake_dns(10, 10, 0, Some("192.0.2.2"), false).await;
    let fin = fake_dns(10, 10, 0, Some("192.0.2.9"), false).await;
    let engine = dns_engine(
        &[
            udp_server("x", miss.port),
            udp_server("y", fast.port),
            udp_server("final", fin.port),
        ],
        "final",
        r#"[{"action":"evaluate","server":"x","tag":"x"},
            {"action":"evaluate","server":"y","tag":"y"},
            {"match_response":"x","response_rcode":"NOERROR","action":"respond","race":true},
            {"match_response":"y","response_rcode":"NOERROR",
             "server":"final","speculative":true}]"#,
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(1, "race.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
    assert!(
        fin.first_after(start).unwrap() < Duration::from_millis(100),
        "{:?}",
        fin.first_after(start)
    );
    assert!(
        start.elapsed() >= Duration::from_millis(190),
        "{:?}",
        start.elapsed()
    );
}
#[tokio::test]
async fn hosts_alias_chain_loop_and_nxdomain() {
    // Stage-1 D26 (hosts.go Exchange /
    // exchangePredefinedDomain + official hosts_test.go).
    let engine = dns_engine(
        &[r#"{"type":"hosts","tag":"h","predefined":{"source.test":"middle.test","middle.test":"target.test","target.test":"192.0.2.1","loop-a.test":"loop-b.test","loop-b.test":"loop-a.test","v4only.test":["192.0.2.2"]}}"#.into()],
        "h",
        "[]",
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "source.test", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 0);
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
    assert_eq!(resp.answers[0].name, "source.test");
    // Alias loop => SERVFAIL.
    let resp = engine
        .dns_exchange(&Message::query(1, "loop-a.test", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 2);
    // Miss and non-IP qtype => NXDOMAIN.
    let resp = engine
        .dns_exchange(&Message::query(1, "missing.test", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 3);
    let resp = engine
        .dns_exchange(&Message::query(1, "target.test", 16), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 3);
    // Hit with only the opposite family => empty NOERROR.
    let resp = engine
        .dns_exchange(&Message::query(1, "v4only.test", TYPE_AAAA), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 0);
    assert!(resp.answers.is_empty());

    // Alias to a non-preferred target goes through the
    // DNS router (final upstream here).
    let upstream = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
    let engine = dns_engine(
        &[
            r#"{"type":"hosts","tag":"h","predefined":{"ext.test":"target.example.org"}}"#.into(),
            udp_server("up", upstream.port),
        ],
        "up",
        r#"[{"domain":["ext.test"],"server":"h"}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "ext.test", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
    assert_eq!(resp.answers[0].name, "ext.test");
}

#[tokio::test]
async fn fakeip_exchange_validation() {
    // Stage-1 D24/D25 (fakeip.go Exchange).
    let engine = dns_engine(
        &[
            udp_server("up", 9),
            r#"{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}"#.into(),
        ],
        "up",
        r#"[{"domain_suffix":["fake.test"],"server":"fake"}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "a.fake.test", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("198.18.0.2".parse().unwrap()));
    // D25: fakeip keys are case-sensitive (official), so the
    // uppercase variant is a distinct allocation.
    let resp = engine
        .dns_exchange(&Message::query(1, "A.FAKE.TEST", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("198.18.0.3".parse().unwrap()));
    // No inet6 range => empty NOERROR for AAAA.
    let resp = engine
        .dns_exchange(&Message::query(1, "a.fake.test", TYPE_AAAA), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 0);
    assert!(resp.answers.is_empty());
    // Non-IP qtype and over-long domain error explicitly.
    let err = engine
        .dns_router()
        .exchange_fakeip(
            &Message::query(1, "a.fake.test", 16),
            Some("198.18.0.0/15"),
            None,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("only IP queries are supported by fakeip"),
        "{err}"
    );
    let long = format!("{}.fake.test", "a".repeat(250));
    let err = engine
        .dns_router()
        .exchange_fakeip(
            &Message::query(1, &long, TYPE_A),
            Some("198.18.0.0/15"),
            None,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("domain name too long for fakeip"), "{err}");
    let err = engine
        .dns_router()
        .exchange_fakeip(&Message::query(1, "a.fake.test", TYPE_A), None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("at least one of inet4_range"), "{err}");
}

#[tokio::test]
async fn local_prefer_go_and_detour_use_resolv_conf_raw() {
    // Stage-1 D27 (local_shared.go exchangeAsync): both
    // prefer_go and a detour exchange raw against the
    // resolv.conf servers; the detour rides the direct
    // outbound's packet connection here.
    let upstream = fake_dns(0, 0, 0, Some("192.0.2.7"), false).await;
    for local in [
        r#"{"type":"local","tag":"local","prefer_go":true}"#,
        r#"{"type":"local","tag":"local","detour":"direct"}"#,
    ] {
        let config = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],"dns":{{"servers":[{local}],"final":"local","disable_cache":true}}}}"#
        );
        let engine = Engine::new(option::parse(&config).unwrap());
        *engine.dns_router().dns_state.resolv.lock().unwrap() = Some(ResolvCache {
            config: Arc::new(ResolvConfig {
                servers: vec![SocketAddr::from(([127, 0, 0, 1], upstream.port))],
                attempts: 1,
                ..ResolvConfig::default()
            }),
            mod_time: None,
            checked: Instant::now(),
            rotate_offset: 0,
        });
        let resp = engine
            .dns_exchange(&Message::query(1, "raw.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.7".parse().unwrap()));
    }
    assert_eq!(upstream.count(), 2);
}
#[test]
fn dns_startup_validation_and_speculative_warning() {
    // transport_manager.go Create errors at startup, not
    // parse; speculative warning in non-legacy mode.
    let engine = Engine::new(
        option::parse(
            r#"{"dns":{"servers":[{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}]}}"#,
        )
        .unwrap(),
    );
    assert_eq!(
        engine.validate_dns_startup().unwrap_err().to_string(),
        "default server cannot be fakeip"
    );
    let engine = Engine::new(
        option::parse(
            r#"{"dns":{"servers":[
                {"type":"udp","tag":"a","server":"1.1.1.1"},
                {"type":"fakeip","tag":"f1","inet4_range":"198.18.0.0/15"},
                {"type":"fakeip","tag":"f2","inet4_range":"198.19.0.0/15"}],
                "final":"a"}}"#,
        )
        .unwrap(),
    );
    assert_eq!(
        engine.validate_dns_startup().unwrap_err().to_string(),
        "multiple fakeip server are not supported"
    );
    let engine = Engine::new(
        option::parse(
            r#"{"log":{"level":"warn"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
                "dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "rules":[{"domain":["example.com"],"action":"route","server":"a","speculative":true}]}}"#,
        )
        .unwrap(),
    );
    engine.logger().start().unwrap();
    engine.validate_dns_startup().unwrap();
    assert!(
        engine
            .logger()
            .entries()
            .iter()
            .any(|e| e.payload().contains("`speculative` has no effect")),
        "{:?}",
        engine.logger().entries()
    );
}

#[tokio::test]
async fn resolved_transport_selects_link_by_routing_domain() {
    // service/resolved transport.go: longest routing
    // domain wins; no matching link is NXDOMAIN.
    let upstream = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
    let config = r#"{"services":[{"type":"resolved","tag":"resolved","listen":"127.0.0.1","listen_port":0}],
        "dns":{"servers":[{"type":"resolved","tag":"r","service":"resolved"}],
        "final":"r","disable_cache":true}}"#;
    let engine = Engine::new(option::parse(config).unwrap());
    {
        let mut links = engine.dns_router().resolved_links.links.lock().unwrap();
        links.insert(
            2,
            ResolvedLinkState {
                dns_ex: vec![(2, vec![127, 0, 0, 1], upstream.port, String::new())],
                domains: vec![("example.com".into(), true)],
                ..Default::default()
            },
        );
    }
    let resp = engine
        .dns_exchange(&Message::query(1, "www.example.com", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
    let resp = engine
        .dns_exchange(&Message::query(2, "other.test", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 3, "no matching link: NXDOMAIN");
}

#[test]
fn interface_name_by_index_resolves_loopback() {
    // S3: SetLink resolves ifindex -> interface name
    // (official InterfaceFinder.ByIndex).
    if std::path::Path::new("/sys/class/net/lo/ifindex").exists() {
        assert_eq!(interface_name_by_index(1).as_deref(), Some("lo"));
    }
    assert_eq!(interface_name_by_index(0), None);
    assert_eq!(interface_name_by_index(-1), None);
    assert_eq!(interface_name_by_index(i32::MAX), None);
}

#[tokio::test]
async fn resolved_transport_dials_with_link_bind_interface() {
    // S3: transport.go updateTransports dials each link's
    // servers with BindInterface = link.iif.Name. A bogus
    // name must fail the exchange (SO_BINDTODEVICE), the
    // loopback name reaches the loopback upstream.
    let upstream = fake_dns(0, 0, 0, Some("192.0.2.10"), false).await;
    let config = r#"{"services":[{"type":"resolved","tag":"resolved","listen":"127.0.0.1","listen_port":0}],
        "dns":{"servers":[{"type":"resolved","tag":"r","service":"resolved"}],
        "final":"r","disable_cache":true}}"#;
    let engine = Engine::new(option::parse(config).unwrap());
    let seed = |name: &str| {
        let mut links = engine.dns_router().resolved_links.links.lock().unwrap();
        links.insert(
            1,
            ResolvedLinkState {
                interface_name: name.into(),
                dns_ex: vec![(2, vec![127, 0, 0, 1], upstream.port, String::new())],
                domains: vec![("example.com".into(), true)],
                ..Default::default()
            },
        );
    };
    if std::path::Path::new("/sys/class/net/lo").exists() {
        seed("lo");
        let resp = engine
            .dns_exchange(&Message::query(1, "www.example.com", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.10".parse().unwrap()));
    }
    seed("no-such-iface-xyz");
    let result = engine
        .dns_exchange(&Message::query(2, "www.example.com", TYPE_A), "test")
        .await;
    assert!(
        result
            .as_ref()
            .map_or(true, |resp| answer_ip(resp).is_none()),
        "bogus bind interface must not answer: {result:?}"
    );
}

#[tokio::test]
async fn https_hints_stripped_before_cache_store() {
    // D8 residual: dns/client.go finishExchange applies
    // response options before storeCache, and cache hits
    // are returned as stored (loadResponseWithOptions does
    // not re-apply). So an ipv4_only first query caches
    // the stripped form for later unrestricted queries,
    // and an unrestricted first query caches both hints
    // for a later ipv4_only hit.
    let server = fake_dns(0, 0, 0, Some("192.0.2.1"), false).await;
    let config = format!(
        r#"{{"dns":{{"servers":[{}],"final":"x"}}}}"#,
        udp_server("x", server.port)
    );
    let query = Message::query(1, "example.org", TYPE_HTTPS);
    let hints = |resp: &Message| record_addresses(&resp.answers[0]);

    let engine = Engine::new(option::parse(&config).unwrap());
    let mut ctx = QueryCtx::basic("test");
    ctx.strategy = Some("ipv4_only".into());
    let resp = engine.exchange_via(&query, "x", &ctx).await.unwrap();
    assert_eq!(hints(&resp), vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
    let before = server.count();
    let ctx = QueryCtx::basic("test");
    let resp = engine.exchange_via(&query, "x", &ctx).await.unwrap();
    assert_eq!(server.count(), before, "second query is a cache hit");
    assert_eq!(
        hints(&resp),
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()],
        "cached form was stripped before storing"
    );

    let engine = Engine::new(option::parse(&config).unwrap());
    let ctx = QueryCtx::basic("test");
    let resp = engine.exchange_via(&query, "x", &ctx).await.unwrap();
    assert_eq!(hints(&resp).len(), 2);
    let before = server.count();
    let mut ctx = QueryCtx::basic("test");
    ctx.strategy = Some("ipv4_only".into());
    let resp = engine.exchange_via(&query, "x", &ctx).await.unwrap();
    assert_eq!(server.count(), before, "second query is a cache hit");
    assert_eq!(
        hints(&resp).len(),
        2,
        "cache hit returned as stored, not re-stripped"
    );
}

#[tokio::test]
async fn legacy_address_limit_rejection_continues_walk() {
    // E3: a legacy ip_cidr DNS rule pre-matches, exchanges
    // via its server under addressLimitResponseCheck, and
    // a response outside the CIDR is rejected so the walk
    // continues to final (dns/router.go exchangeLegacy).
    let x = fake_dns(0, 0, 0, Some("192.0.2.1"), false).await;
    let fin = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
    let servers = [udp_server("x", x.port), udp_server("final", fin.port)];
    let engine = dns_engine(
        &servers,
        "final",
        r#"[{"ip_cidr":["10.0.0.0/8"],"server":"x"}]"#,
        "",
    );
    assert!(engine.legacy_dns_mode());
    let resp = engine
        .dns_exchange(&Message::query(1, "legacy.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
    assert_eq!(x.count(), 1, "address-limit server was exchanged");
    // Non-address queries skip address-limit rules
    // (matchDNS WithAddressLimit && !isAddressQuery).
    let resp = engine
        .dns_exchange(&Message::query(2, "legacy.example.org", 16), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 0);
    assert_eq!(x.count(), 1, "TXT query must not hit the ip_cidr rule");

    // A response inside the CIDR commits the rule.
    let engine = dns_engine(
        &servers,
        "final",
        r#"[{"ip_cidr":["192.0.2.0/24"],"server":"x"}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(3, "legacy.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));

    // Domain + ip_cidr is one OR destination-address group
    // (rule_abstract.go evaluateGroups): the domain match
    // alone satisfies the response check.
    let engine = dns_engine(
        &servers,
        "final",
        r#"[{"domain_suffix":["example.org"],"ip_cidr":["10.0.0.0/8"],"server":"x"}]"#,
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(4, "legacy.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));
}

#[tokio::test]
async fn legacy_rdrc_intercepts_repeat_rejection() {
    // E3: with store_rdrc, the first rejection is recorded
    // and the repeat query is rejected from RDRC without
    // exchanging via the address-limit server again
    // (dns/client.go LoadRDRC/SaveRDRCAsync).
    let x = fake_dns(0, 0, 0, Some("192.0.2.1"), false).await;
    let fin = fake_dns(0, 0, 0, Some("192.0.2.9"), false).await;
    let dir = std::env::temp_dir().join(format!(
        "netlab-rdrc-test-{}-{}",
        std::process::id(),
        x.port
    ));
    let _ = std::fs::create_dir_all(&dir);
    let cache_path = dir.join("cache.db");
    let config = format!(
        r#"{{"log":{{"disabled":true}},
            "dns":{{"servers":[{},{}],"final":"final",
                    "rules":[{{"ip_cidr":["10.0.0.0/8"],"server":"x"}}]}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"default_domain_resolver":"final"}},
            "experimental":{{"cache_file":{{"enabled":true,"path":"{}",
                            "store_rdrc":true,"rdrc_timeout":"1h"}}}}}}"#,
        udp_server("x", x.port),
        udp_server("final", fin.port),
        cache_path.display()
    );
    let engine = Engine::new(option::parse(&config).unwrap());
    engine.start_services().await.unwrap();
    for id in [1u16, 2] {
        let resp = engine
            .dns_exchange(&Message::query(id, "rdrc.example.org", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&resp), Some("192.0.2.9".parse().unwrap()));
    }
    assert_eq!(
        x.count(),
        1,
        "second rejection came from RDRC, not upstream"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_dns_mode_exact_resolution() {
    // D12: dns/router.go resolveLegacyDNSMode +
    // validateLegacyDNSModeDisabledRules, exact flags and
    // error texts (reF1nd baseline).
    let engine_with_rules = |rules: &str, _extra: &str| {
        Engine::new(
            option::parse(&format!(
                r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                    "final":"a","rules":{rules}}}}}"#
            ))
            .unwrap(),
        )
    };
    // Strategy alone needs legacy; strategy + a disabling
    // rule is the deprecated-strategy error.
    let engine = engine_with_rules(
        r#"[{"domain":["example.com"],"server":"a","strategy":"ipv4_only"}]"#,
        "",
    );
    assert!(engine.legacy_dns_mode());
    engine.validate_dns_startup().unwrap();
    let engine = engine_with_rules(
        r#"[{"domain":["example.com"],"server":"a","strategy":"ipv4_only"},
            {"query_type":["A"],"server":"a"}]"#,
        "",
    );
    assert_eq!(
        engine.validate_dns_startup().unwrap_err().to_string(),
        dns::LEGACY_DNS_STRATEGY_MESSAGE
    );
    // Address filter alone needs legacy (ip_accept_any
    // included); + disabling rule -> unbound-fields error.
    for rule in [
        r#"{"ip_cidr":["10.0.0.0/8"],"server":"a"}"#,
        r#"{"ip_is_private":true,"server":"a"}"#,
        r#"{"ip_accept_any":true,"server":"a"}"#,
    ] {
        let engine = engine_with_rules(&format!("[{rule}]"), "");
        assert!(engine.legacy_dns_mode(), "{rule}");
        engine.validate_dns_startup().unwrap();
        // option-level validation may reject first with the
        // same message; either layer must name the fields.
        let config = format!(
            r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                "final":"a","rules":[{rule},
                  {{"action":"evaluate","server":"a","tag":"x"}}]}}}}"#
        );
        let error = match option::parse(&config) {
            Err(e) => e.to_string(),
            Ok(options) => Engine::new(options)
                .validate_dns_startup()
                .unwrap_err()
                .to_string(),
        };
        assert!(error.contains("Response Match Fields"), "{rule}: {error}");
    }
    // ip_version 0 is unset and does not disable; 4 does.
    let engine = engine_with_rules(
        r#"[{"ip_cidr":["10.0.0.0/8"],"ip_version":0,"server":"a"}]"#,
        "",
    );
    assert!(engine.legacy_dns_mode());
    // ip_version 4 disables legacy, so the unbound
    // ip_cidr is rejected (parse or startup layer).
    let config = r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
        "final":"a","rules":[
          {"ip_cidr":["10.0.0.0/8"],"ip_version":4,"server":"a"}]}}"#;
    match option::parse(config) {
        Err(_) => {}
        Ok(options) => {
            let engine = Engine::new(options);
            assert!(!engine.legacy_dns_mode());
            assert!(engine.validate_dns_startup().is_err());
        }
    }
    // Unknown rule-set tag errors (option validation
    // first; engine resolve carries the upstream text).
    let config = r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
        "final":"a","rules":[{"rule_set":["nope"],"server":"a"}]}}"#;
    match option::parse(config) {
        Err(e) => assert!(e.to_string().contains("nope"), "{e}"),
        Ok(options) => assert_eq!(
            Engine::new(options)
                .validate_dns_startup()
                .unwrap_err()
                .to_string(),
            "dns rule[0]: rule-set not found: nope"
        ),
    }
    // Action server validation: unknown + fakeip evaluate.
    let config = r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
        "final":"a","rules":[{"domain":["x.com"],"server":"missing"}]}}"#;
    match option::parse(config) {
        Err(e) => assert!(e.to_string().contains("missing"), "{e}"),
        Ok(options) => assert_eq!(
            Engine::new(options)
                .validate_dns_startup()
                .unwrap_err()
                .to_string(),
            "dns rule[0]: server not found: missing"
        ),
    }
    // Undefined / duplicate evaluate tags and anonymous
    // response matching before evaluate (option validation
    // may reject first with the same texts).
    for (rules, want) in [
        (
            r#"[{"match_response":"x","action":"respond"}]"#,
            "dns rule[0]: undefined evaluate tag: x",
        ),
        (
            r#"[{"action":"evaluate","server":"a","tag":"x"},
                {"action":"evaluate","server":"a","tag":"x"}]"#,
            "dns rule[1]: duplicate evaluate tag: x",
        ),
        (
            r#"[{"match_response":true,"action":"respond"}]"#,
            "dns rule[0]: response-based matching requires a preceding evaluate action",
        ),
    ] {
        let config = format!(
            r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                "final":"a","rules":{rules}}}}}"#
        );
        let error = match option::parse(&config) {
            Err(e) => e.to_string(),
            Ok(options) => Engine::new(options)
                .validate_dns_startup()
                .unwrap_err()
                .to_string(),
        };
        assert!(error.contains(want), "{want}: {error}");
    }
}

#[test]
fn legacy_dns_mode_rule_set_metadata() {
    // D12: rule-set metadata decides needed/disabled and
    // the pure-IP disabled-mode rejection.
    let with_set = |set_rules: &str, dns_rule: &str| {
        Engine::new(
            option::parse(&format!(
                r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                    "final":"a","rules":[{dns_rule}]}},
                   "route":{{"rule_set":[{{"type":"inline","tag":"s","rules":{set_rules}}}]}}}}"#
            ))
            .unwrap(),
        )
    };
    // Pure-IP set: needed without match_source, not with.
    let engine = with_set(
        r#"[{"ip_cidr":["10.0.0.0/8"]}]"#,
        r#"{"rule_set":["s"],"server":"a"}"#,
    );
    assert!(engine.legacy_dns_mode());
    let engine = with_set(
        r#"[{"ip_cidr":["10.0.0.0/8"]}]"#,
        r#"{"rule_set":["s"],"rule_set_ip_cidr_match_source":true,"server":"a"}"#,
    );
    assert!(!engine.legacy_dns_mode());
    // Legacy off (nothing needed, nothing disabled) still
    // runs disabled-mode validation: a pure-IP set without
    // match_response is rejected even with match_source.
    assert_eq!(
        engine.validate_dns_startup().unwrap_err().to_string(),
        format!(
            "validate dns rule[0]: {}",
            dns::LEGACY_DNS_ADDRESS_FILTER_MESSAGE
        )
    );
    // Pure-IP set + disabling rule: deprecated address
    // filter error (match_source does not exempt it).
    let engine = Engine::new(
        option::parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a","rules":[
                  {"rule_set":["s"],"rule_set_ip_cidr_match_source":true,"server":"a"},
                  {"query_type":["A"],"server":"a"}]},
               "route":{"rule_set":[{"type":"inline","tag":"s",
                 "rules":[{"ip_cidr":["10.0.0.0/8"]}]}]}}"#,
        )
        .unwrap(),
    );
    assert_eq!(
        engine.validate_dns_startup().unwrap_err().to_string(),
        format!(
            "validate dns rule[0]: {}",
            dns::LEGACY_DNS_ADDRESS_FILTER_MESSAGE
        )
    );
    // Mixed set: non-IP branch keeps it matchable.
    let engine = Engine::new(
        option::parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a","rules":[
                  {"rule_set":["s"],"server":"a"},
                  {"query_type":["A"],"server":"a"}]},
               "route":{"rule_set":[{"type":"inline","tag":"s",
                 "rules":[{"ip_cidr":["10.0.0.0/8"]},{"domain":["x.com"]}]}]}}"#,
        )
        .unwrap(),
    );
    engine.validate_dns_startup().unwrap();
    // Query-type set disables; with strategy it errors.
    let engine = with_set(
        r#"[{"query_type":["A"]}]"#,
        r#"{"rule_set":["s"],"server":"a","strategy":"ipv4_only"}"#,
    );
    assert_eq!(
        engine.validate_dns_startup().unwrap_err().to_string(),
        dns::LEGACY_DNS_STRATEGY_MESSAGE
    );
    // Empty SRS IP set still counts as ContainsIPCIDR.
    let conditions = option::Conditions {
        ip_set_present: true,
        ..Default::default()
    };
    let metadata = route::ruleset::rule_set_metadata_of_rules(&[option::HeadlessRule::Default(
        Box::new(conditions),
    )]);
    assert!(metadata.contains_ip_cidr);
    assert!(!metadata.contains_non_ip_cidr);
}

#[test]
fn rule_set_ip_cidr_accept_empty_semantics() {
    // D12: accept-empty parses on DNS rules, forces
    // legacy, errors when another rule disables it, and
    // matches inside the referenced set with no address.
    let config = |rules: &str| {
        format!(
            r#"{{"dns":{{"servers":[{{"type":"udp","tag":"a","server":"1.1.1.1"}}],
                "final":"a","rules":{rules}}},
               "route":{{"rule_set":[{{"type":"inline","tag":"s",
                 "rules":[{{"ip_cidr":["10.0.0.0/8"]}}]}}]}}}}"#
        )
    };
    let engine = Engine::new(
        option::parse(&config(
            r#"[{"rule_set":["s"],"rule_set_ip_cidr_accept_empty":true,"server":"a"}]"#,
        ))
        .unwrap(),
    );
    assert!(engine.legacy_dns_mode());
    engine.validate_dns_startup().unwrap();
    // Matching: domain target, no response IPs -> accept.
    let target = common::Target {
        host: "example.com".into(),
        port: 53,
        network: "udp".into(),
        inbound: String::new(),
        meta: Default::default(),
    };
    let rule = &engine.options().dns.rules[0];
    let option::DnsRule::Default { conditions, .. } = rule else {
        panic!("default rule");
    };
    assert!(engine.conditions_match(conditions, &target, false));
    // Without the flag the same target does not match.
    let engine =
        Engine::new(option::parse(&config(r#"[{"rule_set":["s"],"server":"a"}]"#)).unwrap());
    let option::DnsRule::Default { conditions, .. } = &engine.options().dns.rules[0] else {
        panic!("default rule");
    };
    assert!(!engine.conditions_match(conditions, &target, false));
    // Accept-empty + disabling rule: deprecated error,
    // even with match_response bound.
    let engine = Engine::new(
        option::parse(&config(
            r#"[{"action":"evaluate","server":"a"},
                {"rule_set":["s"],"rule_set_ip_cidr_accept_empty":true,
                 "match_response":true,"server":"a"}]"#,
        ))
        .unwrap(),
    );
    assert_eq!(
        engine.validate_dns_startup().unwrap_err().to_string(),
        format!(
            "validate dns rule[1]: {}",
            dns::LEGACY_RULE_SET_ACCEPT_EMPTY_MESSAGE
        )
    );
    // Route rules reject the DNS-only field explicitly.
    assert!(option::parse(
        r#"{"route":{"rules":[{"rule_set":["s"],
            "rule_set_ip_cidr_accept_empty":true,"outbound":"direct"}],
            "rule_set":[{"type":"inline","tag":"s","rules":[{"domain":["x.com"]}]}]},
           "outbounds":[{"type":"direct","tag":"direct"}]}"#
    )
    .is_err());
}

#[test]
fn legacy_mode_freeze_rejects_metadata_flip() {
    // D12: after finalize, a rule-set update flipping the
    // mode is rejected and previous rules stay; before
    // finalize installs are not blocked.
    let engine = Engine::new(
        option::parse(
            r#"{"dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}],
                "final":"a","rules":[{"rule_set":["s"],"server":"a"}]},
               "route":{"rule_set":[{"type":"inline","tag":"s",
                 "rules":[{"domain":["x.com"]}]}]}}"#,
        )
        .unwrap(),
    );
    assert!(!engine.legacy_dns_mode());
    engine.finalize_dns_legacy_mode().unwrap();
    let ip_conditions = option::Conditions {
        ip_cidr: vec!["10.0.0.0/8".into()],
        ..Default::default()
    };
    let error = engine
        .install_rule_set(
            "s",
            route::ruleset::RuleSetState {
                rules: vec![option::HeadlessRule::Default(Box::new(ip_conditions))].into(),
                loaded: true,
                ..Default::default()
            },
        )
        .unwrap_err()
        .to_string();
    assert_eq!(error, dns::LEGACY_DNS_ADDRESS_FILTER_MESSAGE);
    // Previous (domain) rules retained.
    let metadata = engine.rule_set_metadata("s").unwrap();
    assert!(!metadata.contains_ip_cidr);
    assert!(metadata.contains_non_ip_cidr);
}

#[test]
fn per_instance_log_tags_reach_entries() {
    // L5: instance-owned lines carry
    // <category>/<type>[<tag>] (box.go logFactory).
    let engine = Engine::new(
        option::parse(
            r#"{"log":{"level":"info"},
               "experimental":{"clash_api":{"external_controller":"127.0.0.1:0"}},
               "inbounds":[{"type":"mixed","tag":"in","listen_port":0}],
               "outbounds":[
                 {"type":"direct","tag":"direct"},
                 {"type":"selector","tag":"sel","outbounds":["direct"]}],
               "dns":{"servers":[{"type":"udp","tag":"a","server":"1.1.1.1"}]},
               "services":[{"type":"oom-killer","tag":"oom"}],
               "providers":[{"type":"inline","tag":"p","outbounds":[]}]}"#,
        )
        .unwrap(),
    );
    assert_eq!(engine.inbound_log_tag("in"), "inbound/mixed[in]");
    assert_eq!(engine.outbound_log_tag("sel"), "outbound/selector[sel]");
    assert_eq!(engine.outbound_log_tag("direct"), "outbound/direct[direct]");
    assert_eq!(engine.dns_server_log_tag("a"), "dns/udp[a]");
    assert_eq!(engine.service_log_tag("oom"), "service/oom-killer[oom]");
    assert_eq!(engine.provider_log_tag("p"), "provider/inline[p]");
    engine.logger().start().unwrap();
    engine.select("sel", "direct").unwrap();
    // Selection to the already-selected member logs only
    // on change; force a second member path via direct
    // log_tagged through the resolved tag instead.
    engine.log_tagged(
        common::LogLevel::Info,
        &engine.outbound_log_tag("sel"),
        "probe".to_string(),
    );
    assert!(
        engine
            .logger()
            .entries()
            .iter()
            .any(|e| e.tag == "outbound/selector[sel]"),
        "{:?}",
        engine.logger().entries()
    );
}

// ---- D27 local default resolver (local.go ExchangeAsync) ----

fn seed_resolv(engine: &Engine, config: ResolvConfig) {
    *engine.dns_router().dns_state.resolv.lock().unwrap() = Some(ResolvCache {
        config: Arc::new(config),
        mod_time: None,
        checked: Instant::now(),
        rotate_offset: 0,
    });
}

#[test]
fn resolv_conf_systemconfig_details() {
    // systemconfig source_resolv.go + config.go.
    let config = parse_resolv_conf(
        "nameserver 192.0.2.53\nsearch corp.example . example.\noptions timeout:-3 attempts:0 rotate single-request-reopen trust-ad no-reload\n",
    );
    assert_eq!(config.search, vec!["corp.example.", "example."]);
    assert_eq!(config.timeout, Duration::from_secs(1), "max(value, 1)");
    assert_eq!(config.attempts, 1);
    assert!(config.rotate && config.single_request && config.trust_ad && config.no_reload);
    assert_eq!(
        config.signature(),
        vec!["192.0.2.53:53", "corp.example.", "example."]
    );
    let domain = parse_resolv_conf("domain corp.example\n");
    assert_eq!(domain.search, vec!["corp.example."]);
    // defaultSearch: hostname domain unless under .local.
    assert_eq!(
        default_search_from_hostname("host.corp.example"),
        vec!["corp.example."]
    );
    assert!(default_search_from_hostname("host.local").is_empty());
    assert!(default_search_from_hostname("host").is_empty());
    assert!(default_search_from_hostname("host.").is_empty());
    // Equal ignores no-reload (source state).
    let mut other = config.clone();
    other.no_reload = false;
    assert!(config.equal(&other));
    other.trust_ad = false;
    assert!(!config.equal(&other));
}

#[test]
fn local_fan_out_and_neighbor_host() {
    // transport.NewFanOutRequest + local_neighbor.go.
    let mut query = Message::query(7, "www.example.com", TYPE_A);
    query.flags = 0x0030;
    query.edns = Some(Edns {
        udp_size: 1232,
        extended_rcode: 0,
        version: 0,
        flags: 0x8000,
        options: vec![(8, vec![0, 24, 0, 192, 0, 2])],
    });
    let request = fan_out_request(&query, true);
    assert_eq!(request.flags, 0x0100 | 0x0020, "RD + AD from trust-ad");
    let edns = request.edns.unwrap();
    assert_eq!(edns.udp_size, 16 * 1024);
    assert_eq!(edns.flags, 0, "DO clear");
    assert!(edns.options.is_empty(), "ECS does not leak");
    assert_eq!(fan_out_request(&query, false).flags, 0x0100);

    let suffixes = vec![".home.arpa".to_string()];
    assert_eq!(
        extract_neighbor_host("printer.home.arpa", &suffixes).as_deref(),
        Some("printer")
    );
    assert_eq!(extract_neighbor_host("a.b.home.arpa", &suffixes), None);
    assert_eq!(extract_neighbor_host("home.arpa", &suffixes), None);
    assert_eq!(extract_neighbor_host("printer.other", &suffixes), None);
}

#[tokio::test]
async fn local_default_exchanges_raw_and_local_zone_goes_mdns() {
    // local.go ExchangeAsync: the default (prefer_go off,
    // no detour) A query is a raw resolv.conf exchange,
    // not a system-resolver synthesis; .local never
    // reaches the resolv.conf servers.
    let upstream = fake_dns(0, 0, 0, Some("192.0.2.11"), false).await;
    let config = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
        "dns":{"servers":[{"type":"local","tag":"local"}],"final":"local","disable_cache":true}}"#;
    let engine = Engine::new(option::parse(config).unwrap());
    seed_resolv(
        &engine,
        ResolvConfig {
            servers: vec![SocketAddr::from(([127, 0, 0, 1], upstream.port))],
            attempts: 1,
            ..ResolvConfig::default()
        },
    );
    let resp = engine
        .dns_exchange(&Message::query(1, "raw.example.org", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.11".parse().unwrap()));
    assert_eq!(upstream.count(), 1);
    // .local routes to mDNS: the resolv.conf upstream is
    // not queried (mDNS may answer empty or error when no
    // usable interface exists in the sandbox).
    let _ = engine
        .dns_exchange(&Message::query(2, "printer.local", TYPE_A), "test")
        .await;
    assert_eq!(upstream.count(), 1, ".local must not hit resolv.conf");
}

#[test]
fn resolved_scope_specs_and_selection() {
    // local_resolved_linux.go checkResolved + selectScopes.
    use service::service_runtime::DbusValue as V;
    let dns_ex = |index: i32, ip: [u8; 4], port: u16, name: &str| {
        V::Struct(vec![
            V::Int32(index),
            V::Int32(2), // AF_INET family (Manager DNSEx a(iiayqs))
            V::Array(ip.iter().map(|byte| V::Byte(*byte)).collect()),
            V::Uint16(port),
            V::Str(name.to_string()),
        ])
    };
    let properties = vec![
        (
            "DNSEx".to_string(),
            V::Array(vec![
                dns_ex(0, [192, 0, 2, 53], 0, ""),
                dns_ex(2, [198, 51, 100, 53], 5353, "dns.corp.example"),
                dns_ex(3, [203, 0, 113, 53], 0, ""),
            ]),
        ),
        (
            "Domains".to_string(),
            V::Array(vec![
                V::Struct(vec![
                    V::Int32(2),
                    V::Str("corp.example".into()),
                    V::Bool(true),
                ]),
                V::Struct(vec![
                    V::Int32(2),
                    V::Str("search.example".into()),
                    V::Bool(false),
                ]),
                V::Struct(vec![V::Int32(0), V::Str("~.".into()), V::Bool(true)]),
            ]),
        ),
        ("DNSOverTLS".to_string(), V::Str("opportunistic".into())),
    ];
    let specs = resolved_scope_specs(&properties, "eth0", &|index| match index {
        2 => Some(ResolvedLinkInfo {
            interface_name: "wlan0".into(),
            scopes_mask: 1,
            dns_over_tls_mode: "yes".into(),
            default_route: false,
        }),
        // Link 3 has no unicast DNS scope: dropped.
        _ => Some(ResolvedLinkInfo {
            interface_name: "tun0".into(),
            scopes_mask: 0,
            dns_over_tls_mode: String::new(),
            default_route: true,
        }),
    })
    .unwrap();
    assert_eq!(specs.len(), 2, "global + wlan0; tun0 dropped");
    assert_eq!(specs[0].interface_name, "eth0");
    assert_eq!(specs[0].dns_over_tls_mode, "opportunistic");
    assert!(specs[0].default_route && !specs[0].fallback);
    assert_eq!(specs[1].interface_name, "wlan0");
    assert_eq!(specs[1].servers[0].port, 5353);
    assert_eq!(specs[1].search, vec!["search.example."]);
    let set = ResolvedServerSet::from_specs(specs);
    assert_eq!(set.search_domains, vec!["search.example."]);
    assert_eq!(set.server_addresses.len(), 2);
    // Best match level wins: corp.example scope only.
    let selected = set.select_scopes("host.corp.example");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].spec.interface_name, "wlan0");
    // Unmatched name: the default-route global scope.
    let selected = set.select_scopes("www.example.org");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].spec.interface_name, "eth0");

    // FallbackDNS becomes the last-resort global scope
    // when nothing else serves default route.
    let properties = vec![
        ("DNSEx".to_string(), V::Array(vec![])),
        (
            "FallbackDNSEx".to_string(),
            V::Array(vec![dns_ex(0, [192, 0, 2, 1], 0, "")]),
        ),
    ];
    let specs = resolved_scope_specs(&properties, "eth0", &|_| None).unwrap();
    assert_eq!(specs.len(), 1);
    assert!(specs[0].fallback);
    assert_eq!(
        resolved_scope_match(&specs[0], "www.example.org"),
        RESOLVED_SCOPE_LAST_RESORT
    );
    // No servers anywhere: official error.
    let properties = vec![("DNSEx".to_string(), V::Array(vec![]))];
    assert_eq!(
        resolved_scope_specs(&properties, "eth0", &|_| None)
            .unwrap_err()
            .to_string(),
        "no DNS servers configured"
    );
}

#[tokio::test]
async fn local_resolved_scope_exchange_and_servfail_advance() {
    // resolvedScope.exchange: SERVFAIL advances to the
    // next server and sticks for later queries.
    let failing = fake_dns(0, 0, 2, None, false).await;
    let working = fake_dns(0, 0, 0, Some("192.0.2.12"), false).await;
    let config = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
        "dns":{"servers":[{"type":"local","tag":"local"}],"final":"local","disable_cache":true}}"#;
    let engine = Arc::new(Engine::new(option::parse(config).unwrap()));
    seed_resolv(
        &engine,
        ResolvConfig {
            servers: vec![SocketAddr::from(([127, 0, 0, 53], 53))],
            systemd_resolved: true,
            attempts: 1,
            ..ResolvConfig::default()
        },
    );
    let server = |port: u16| ResolvedServerSpec {
        address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        zone: String::new(),
        port,
        server_name: String::new(),
    };
    let set = Arc::new(ResolvedServerSet::from_specs(vec![ResolvedScopeSpec {
        interface_name: "lo".into(),
        dns_over_tls_mode: String::new(),
        domains: vec!["example.".into()],
        search: vec!["example.".into()],
        default_route: true,
        fallback: false,
        servers: vec![server(failing.port), server(working.port)],
    }]));
    {
        let mut state = engine
            .dns_router()
            .dns_state
            .resolved_client
            .lock()
            .unwrap();
        state.bus_available = Some(true);
        state.server_set = Some(set.clone());
        state.seeded = true;
    }
    let resp = engine
        .dns_exchange(&Message::query(1, "www.example", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.12".parse().unwrap()));
    assert_eq!(failing.count(), 1);
    assert_eq!(working.count(), 1);
    assert_eq!(
        set.scopes[0]
            .current_server
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "current server advanced past SERVFAIL"
    );
    // Environment/signature and configuration accessors
    // follow the resolved set.
    assert_eq!(engine.local_search_domains(false), vec!["example."]);
    assert_eq!(
        engine.local_server_addresses(false),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST); 2]
    );
    assert!(engine
        .dns_router()
        .local_environment(false)
        .iter()
        .any(|entry| entry.starts_with("lo/127.0.0.1:")));
}

#[tokio::test]
async fn local_resolved_loads_scopes_over_mock_system_bus() {
    // DBusResolvedResolver checkResolved over a mock
    // system bus: Hello, Peer.Ping, Manager GetAll,
    // GetLink, Link GetAll.
    use service::service_runtime::{dbus_decode_message, dbus_encode_message, DbusValue as V};
    let upstream = fake_dns(0, 0, 0, Some("192.0.2.13"), false).await;
    let dir = std::env::temp_dir().join(format!("nq-dbus-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let socket_path = dir.join("bus.sock");
    let _ = std::fs::remove_file(&socket_path);
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let upstream_port = upstream.port;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // AUTH line then BEGIN.
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut authed = false;
        loop {
            if !authed {
                if buffer.windows(2).any(|window| window == b"\r\n") {
                    buffer.clear();
                    stream.write_all(b"OK 0123456789abcdef\r\n").await.unwrap();
                    authed = true;
                    continue;
                }
            } else if buffer.starts_with(b"BEGIN\r\n") {
                buffer.drain(..7);
                break;
            }
            let count = stream.read(&mut chunk).await.unwrap();
            assert!(count > 0);
            buffer.extend_from_slice(&chunk[..count]);
        }
        let dict = |entries: Vec<(&str, &str, V)>| {
            V::Array(
                entries
                    .into_iter()
                    .map(|(key, signature, value)| {
                        V::DictEntry(
                            Box::new(V::Str(key.to_string())),
                            Box::new(V::Variant(signature.to_string(), Box::new(value))),
                        )
                    })
                    .collect(),
            )
        };
        loop {
            let Some(result) = dbus_decode_message(&buffer) else {
                let count = stream.read(&mut chunk).await.unwrap();
                if count == 0 {
                    return;
                }
                buffer.extend_from_slice(&chunk[..count]);
                continue;
            };
            let (message, consumed) = result.unwrap();
            buffer.drain(..consumed);
            let reply = |signature: &str, body: Vec<V>| {
                dbus_encode_message(
                    2,
                    1000 + message.serial,
                    &[(5, "u", V::Uint32(message.serial))],
                    signature,
                    &body,
                )
            };
            let encoded = match message.member.as_str() {
                "Hello" => reply("s", vec![V::Str(":1.42".into())]),
                "Ping" => reply("", vec![]),
                "GetLink" => reply(
                    "o",
                    vec![V::ObjectPath("/org/freedesktop/resolve1/link/_31".into())],
                ),
                "GetAll" => {
                    let interface = match message.body.first() {
                        Some(V::Str(name)) => name.clone(),
                        _ => String::new(),
                    };
                    if interface.ends_with("Manager") {
                        reply(
                            "a{sv}",
                            vec![dict(vec![
                                (
                                    "DNSEx",
                                    "a(iiayqs)",
                                    V::Array(vec![V::Struct(vec![
                                        V::Int32(1),
                                        V::Int32(2),
                                        V::Array(vec![
                                            V::Byte(127),
                                            V::Byte(0),
                                            V::Byte(0),
                                            V::Byte(1),
                                        ]),
                                        V::Uint16(upstream_port),
                                        V::Str(String::new()),
                                    ])]),
                                ),
                                (
                                    "Domains",
                                    "a(isb)",
                                    V::Array(vec![V::Struct(vec![
                                        V::Int32(1),
                                        V::Str("example".into()),
                                        V::Bool(true),
                                    ])]),
                                ),
                                ("DNSOverTLS", "s", V::Str(String::new())),
                            ])],
                        )
                    } else {
                        reply(
                            "a{sv}",
                            vec![dict(vec![
                                ("ScopesMask", "t", V::Uint64(1)),
                                ("DNSOverTLS", "s", V::Str(String::new())),
                                ("DefaultRoute", "b", V::Bool(true)),
                            ])],
                        )
                    }
                }
                other => panic!("unexpected dbus member {other}"),
            };
            stream.write_all(&encoded).await.unwrap();
        }
    });
    std::env::set_var(
        "DBUS_SYSTEM_BUS_ADDRESS",
        format!("unix:path={}", socket_path.display()),
    );
    let config = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
        "dns":{"servers":[{"type":"local","tag":"local"}],"final":"local","disable_cache":true}}"#;
    let engine = Arc::new(Engine::new(option::parse(config).unwrap()));
    seed_resolv(
        &engine,
        ResolvConfig {
            servers: vec![SocketAddr::from(([127, 0, 0, 53], 53))],
            systemd_resolved: true,
            attempts: 1,
            ..ResolvConfig::default()
        },
    );
    let result = engine
        .dns_exchange(&Message::query(1, "www.example", TYPE_A), "test")
        .await;
    std::env::remove_var("DBUS_SYSTEM_BUS_ADDRESS");
    server.abort();
    let resp = result.unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.13".parse().unwrap()));
    assert_eq!(upstream.count(), 1);
}

#[tokio::test]
async fn route_resolve_disable_cache_bypasses_dns_cache() {
    // RouteActionResolve disable_cache reaches Lookup:
    // two route walks query upstream twice despite the
    // DNS cache being enabled.
    let upstream = fake_dns(0, 0, 0, Some("192.0.2.44"), false).await;
    let config = format!(
        r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
        "dns":{{"servers":[{}],"final":"remote","strategy":"ipv4_only"}},
        "route":{{"rules":[{{"action":"resolve","server":"remote",
            "disable_cache":true}}],"final":"direct"}}}}"#,
        udp_server("remote", upstream.port)
    );
    let engine = Arc::new(Engine::new(option::parse(&config).unwrap()));
    for _ in 0..2 {
        let mut target = Target {
            host: "resolve.example.org".into(),
            port: 443,
            network: "tcp".into(),
            inbound: "test".into(),
            meta: Default::default(),
        };
        engine.route_async(&mut target).await.unwrap();
        assert_eq!(
            target.meta.destination_ips,
            vec!["192.0.2.44".parse::<IpAddr>().unwrap()]
        );
    }
    assert_eq!(upstream.count(), 2);
}

// ---- resource boundedness batch 2 (DNS concurrency) ----

async fn concurrent_exchanges(
    engine: &Arc<Engine>,
    names: Vec<String>,
) -> Vec<Result<Message, String>> {
    let mut handles = Vec::new();
    for (index, name) in names.into_iter().enumerate() {
        let engine = engine.clone();
        handles.push(tokio::spawn(async move {
            engine
                .dns_exchange(&Message::query(index as u16, &name, TYPE_A), "test")
                .await
                .map_err(|error| error.to_string())
        }));
    }
    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap());
    }
    results
}

#[tokio::test]
async fn per_server_gate_servfails_instead_of_queueing() {
    // Batch 2 item 1: 70 concurrent distinct queries at
    // one slow server: 64 take per-server permits, the
    // rest SERVFAIL immediately (no queue), upstream sees
    // exactly the permitted count, and the drop is counted
    // in the stats snapshot (item 6).
    let upstream = fake_dns(2000, 2000, 0, Some("192.0.2.1"), false).await;
    let engine = dns_engine(&[udp_server("up", upstream.port)], "up", "[]", "");
    let names: Vec<String> = (0..70).map(|i| format!("n{i}.test")).collect();
    let started = Instant::now();
    let results = concurrent_exchanges(&engine, names).await;
    let servfail = results
        .iter()
        .filter(|r| r.as_ref().is_ok_and(|resp| resp.rcode() == 2))
        .count();
    let ok = results
        .iter()
        .filter(|r| r.as_ref().is_ok_and(|resp| resp.rcode() == 0))
        .count();
    assert_eq!(ok, DNS_EXCHANGE_PER_SERVER_LIMIT, "results: {results:?}");
    assert_eq!(servfail, 70 - DNS_EXCHANGE_PER_SERVER_LIMIT);
    assert_eq!(upstream.count(), DNS_EXCHANGE_PER_SERVER_LIMIT);
    assert!(
        started.elapsed() < Duration::from_millis(3500),
        "gate-full queries queued instead of failing fast: {:?}",
        started.elapsed()
    );
    let bounded = engine.memory_stats().dns_bounded;
    assert_eq!(
        bounded.gate_dropped_per_server as usize,
        70 - DNS_EXCHANGE_PER_SERVER_LIMIT
    );
    assert_eq!(bounded.exchange_in_flight, 0);
}

#[tokio::test]
async fn numeric_dns_final_starts_and_answers_but_cycle_fails_startup() {
    let first = fake_dns(0, 0, 0, Some("192.0.2.1"), false).await;
    let second = fake_dns(0, 0, 0, Some("192.0.2.2"), false).await;
    for outbounds in ["[]", r#"[{"type":"direct","tag":"direct"}]"#] {
        let config = format!(
            r#"{{"dns":{{"servers":[{},{}],"final":"two"}},
            "inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
            "outbounds":{outbounds}}}"#,
            udp_server("one", first.port),
            udp_server("two", second.port)
        );
        let engine = Engine::new(option::parse(&config).unwrap());
        let start = engine.start_inbounds().await;
        eprintln!(
            "D08 implicit={} started={}",
            outbounds == "[]",
            start.is_ok()
        );
        assert_eq!(start.unwrap().len(), 1);
        let response = engine
            .dns_exchange(&Message::query(1, "final.test", TYPE_A), "test")
            .await
            .unwrap();
        assert_eq!(answer_ip(&response), Some("192.0.2.2".parse().unwrap()));
        engine.close_tasks();
    }
    assert_eq!((first.count(), second.count()), (0, 2));

    let config = r#"{"dns":{"servers":[
        {"type":"udp","tag":"x","server":"x.test","domain_resolver":"y"},
        {"type":"udp","tag":"y","server":"y.test","domain_resolver":"x"}],"final":"x"},
        "route":{"default_domain_resolver":"x"}}"#;
    let engine = Engine::new(option::parse(config).unwrap());
    let error = engine.start_inbounds().await.unwrap_err().to_string();
    assert!(error.contains("circular server dependency"), "{error}");
}

#[tokio::test]
async fn ip_version_dns_rules_follow_question_type() {
    let a = fake_dns(0, 0, 0, Some("192.0.2.4"), false).await;
    let aaaa = fake_dns(0, 0, 0, None, false).await;
    let other = fake_dns(0, 0, 3, None, false).await;
    let engine = dns_engine(
        &[
            udp_server("v4", a.port),
            udp_server("v6", aaaa.port),
            udp_server("other", other.port),
        ],
        "other",
        r#"[{"ip_version":4,"server":"v4"},{"ip_version":6,"server":"v6"}]"#,
        "",
    );
    for (qtype, code) in [(TYPE_A, 0), (TYPE_AAAA, 0), (TYPE_HTTPS, 3)] {
        let resp = engine
            .dns_exchange(&Message::query(qtype, "family.test", qtype), "test")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), code);
    }
    assert_eq!((a.count(), aaaa.count(), other.count()), (1, 1, 1));
}

#[tokio::test]
async fn group_fast_servfail_returns_first_response() {
    // Check the slow peer's state, independent of absolute CI scheduling time.
    for (case, fast_code, slow_code) in [
        ("servfail", 2, 0),
        ("nxdomain", 3, 0),
        ("both_servfail", 2, 2),
    ] {
        let fast = fake_dns(0, 0, fast_code, None, false).await;
        let slow = fake_dns(150, 150, slow_code, Some("192.0.2.9"), false).await;
        let engine = dns_engine(
            &[
                udp_server("slow", slow.port),
                udp_server("fast", fast.port),
                r#"{"type":"group","tag":"g","servers":["slow","fast"]}"#.into(),
            ],
            "g",
            "[]",
            "",
        );
        let start = Instant::now();
        let resp = engine
            .dns_exchange(&Message::query(1, "race.test", TYPE_A), "test")
            .await
            .unwrap();
        let ready = slow.reply_ready.load(std::sync::atomic::Ordering::SeqCst);
        eprintln!(
            "D07 case={case} rcode={} elapsed_us={} slow_ready={ready}",
            resp.rcode(),
            start.elapsed().as_micros()
        );
        assert_eq!(resp.rcode(), fast_code);
        assert!(answer_ip(&resp).is_none());
        assert!(!ready);
    }
    let bad = fake_dns(0, 0, 2, None, false).await;
    let engine = dns_engine(
        &[
            udp_server("bad", bad.port),
            r#"{"type":"group","tag":"g","servers":["bad"]}"#.into(),
        ],
        "g",
        "[]",
        "",
    );
    let resp = engine
        .dns_exchange(&Message::query(2, "race.test", TYPE_A), "test")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 2);
}

#[tokio::test]
async fn group_transport_error_still_waits_for_response() {
    // Close a real TCP connection after reading the DNS frame length.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let failed = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(stream.read_u16().await.unwrap() > 0);
        drop(stream);
        Instant::now()
    });
    let good = fake_dns(50, 50, 0, Some("192.0.2.11"), false).await;
    let engine = dns_engine(
        &[
            format!(r#"{{"type":"tcp","tag":"closed","server":"127.0.0.1","server_port":{port}}}"#),
            udp_server("good", good.port),
            r#"{"type":"group","tag":"g","servers":["closed","good"]}"#.into(),
        ],
        "g",
        "[]",
        "",
    );
    let start = Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(4, "race.test", TYPE_A), "test")
        .await
        .unwrap();
    let end = Instant::now();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), failed)
            .await
            .unwrap()
            .unwrap()
            < end
    );
    eprintln!(
        "D07 case=transport rcode={} elapsed_us={}",
        resp.rcode(),
        (end - start).as_micros()
    );
    assert_eq!(resp.rcode(), 0);
    assert_eq!(answer_ip(&resp), Some("192.0.2.11".parse().unwrap()));
}

fn cache_engine(servers: &[String], final_tag: &str) -> Arc<Engine> {
    let config = format!(
        r#"{{"dns":{{"servers":[{}],"final":"{final_tag}"}}}}"#,
        servers.join(",")
    );
    Engine::new(option::parse(&config).unwrap())
}

#[tokio::test]
async fn singleflight_follower_retries_capped() {
    // Batch 2 item 5: 10 waiters on a fast-SERVFAIL
    // server must not rotate into 10 serial upstream
    // exchanges; follower retries are capped (3) with
    // backoff, so upstream sees only a few rounds.
    let upstream = fake_dns(30, 30, 2, None, false).await;
    let engine = cache_engine(&[udp_server("up", upstream.port)], "up");
    let names = vec!["same.test".to_string(); 10];
    let results = concurrent_exchanges(&engine, names).await;
    assert!(
        results
            .iter()
            .all(|r| r.as_ref().is_ok_and(|resp| resp.rcode() == 2)),
        "results: {results:?}"
    );
    assert!(
        upstream.count() < 10,
        "followers rotated through {} upstream exchanges",
        upstream.count()
    );
    assert!(
        engine.memory_stats().dns_bounded.follower_retry_exhausted > 0,
        "retry cap never engaged"
    );
}

#[tokio::test]
async fn singleflight_follower_overflow_exchanges_solo() {
    // Batch 2 item 5: waiters past the follower cap
    // exchange solo (gate-bounded) instead of piling onto
    // the leader; everyone still gets the answer and the
    // overflow is counted.
    let upstream = fake_dns(1500, 1500, 0, Some("192.0.2.7"), false).await;
    let engine = cache_engine(&[udp_server("up", upstream.port)], "up");
    let total = DNS_SINGLEFLIGHT_FOLLOWER_LIMIT + 6;
    let names = vec!["same.test".to_string(); total];
    let results = concurrent_exchanges(&engine, names).await;
    assert!(
        results
            .iter()
            .all(|r| r.as_ref().is_ok_and(|resp| resp.rcode() == 0)),
        "results: {results:?}"
    );
    // 1 leader + solo overflow exchanges; far below one
    // upstream exchange per query.
    assert!(upstream.count() >= 2, "count {}", upstream.count());
    assert!(upstream.count() <= 8, "count {}", upstream.count());
    assert!(engine.memory_stats().dns_bounded.follower_overflow > 0);
}
