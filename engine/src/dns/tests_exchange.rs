use super::*;

// ---- stage-1 batch 3+4: group race (D6), action/global
// strategy on raw exchanges (D7/D8), dual-family Lookup
// (D9), race/speculative (D12) ----

struct FakeDns {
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
    FakeDns { port, count, first }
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
        .exchange_fakeip(
            &Message::query(1, "a.fake.test", 16),
            Some("198.18.0.0/15"),
            None,
        )
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("only IP queries are supported by fakeip"),
        "{err}"
    );
    let long = format!("{}.fake.test", "a".repeat(250));
    let err = engine
        .exchange_fakeip(
            &Message::query(1, &long, TYPE_A),
            Some("198.18.0.0/15"),
            None,
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("domain name too long for fakeip"), "{err}");
    let err = engine
        .exchange_fakeip(&Message::query(1, "a.fake.test", TYPE_A), None, None)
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
        *engine.dns_state.resolv.lock().unwrap() = Some(ResolvCache {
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
    engine.logger.start().unwrap();
    engine.validate_dns_startup().unwrap();
    assert!(
        engine
            .logger
            .entries()
            .iter()
            .any(|e| e.payload().contains("`speculative` has no effect")),
        "{:?}",
        engine.logger.entries()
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
        let mut links = engine.resolved_links.links.lock().unwrap();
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
        let mut links = engine.resolved_links.links.lock().unwrap();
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
