use singbox::dns::{Edns, Message, Record, TYPE_A};
use singbox::Engine;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// Fake TCP DNS upstream answering A with a fixed IP; counts queries.
async fn fake_dns_tcp(answer: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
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
                    let query = Message::decode(&buf).unwrap();
                    let mut resp = query.response_to(0);
                    if query.questions[0].qtype == TYPE_A {
                        resp.answers
                            .push(Record::a(&query.questions[0].name, 300, answer));
                    }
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

#[tokio::test]
async fn dns_rules_reject_predefined_and_domain_dial() {
    let echo = echo_server().await;
    let (upstream_a, count_a) = fake_dns_tcp(Ipv4Addr::new(127, 0, 0, 1)).await;
    let (upstream_b, _count_b) = fake_dns_tcp(Ipv4Addr::new(127, 0, 0, 2)).await;
    let json = format!(
        r#"{{
          "dns": {{
            "servers": [
              {{"type":"tcp","tag":"a","server":"127.0.0.1","server_port":{}}},
              {{"type":"tcp","tag":"b","server":"127.0.0.1","server_port":{}}},
              {{"type":"hosts","tag":"hosts","predefined":{{"host.test":["127.0.0.1"]}}}},
              {{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}}
            ],
            "rules": [
              {{"domain_suffix":"b.test","server":"b"}},
              {{"domain":"reject.test","action":"reject"}},
              {{"domain":"pre.test","action":"predefined","answer":["pre.test. 300 IN A 1.2.3.4"]}},
              {{"domain_suffix":"fake.test","server":"fake"}}
            ],
            "final": "a",
            "strategy": "ipv4_only"
          }},
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"sel","outbounds":["direct"],"default":"direct"}}
          ],
          "route": {{
            "rules": [{{"port":53,"action":"hijack-dns"}}],
            "final": "sel",
            "default_domain_resolver": "a"
          }}
        }}"#,
        upstream_a.port(),
        upstream_b.port()
    );
    let options = option::parse(&json).unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();

    // Rule routing: b.test via server b, others via final a; cache hits.
    let ips = engine
        .resolve_domain("x.b.test", None, None, "in", false)
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))]);
    let ips = engine
        .resolve_domain("echo.test", None, None, "in", false)
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    let before = count_a.load(Ordering::SeqCst);
    engine
        .resolve_domain("echo.test", None, None, "in", false)
        .await
        .unwrap();
    assert_eq!(count_a.load(Ordering::SeqCst), before, "cache should hit");

    // Reject => REFUSED, predefined => fixed answer.
    let resp = engine
        .dns_exchange(&Message::query(1, "reject.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 5);
    let resp = engine
        .dns_exchange(&Message::query(2, "pre.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(
        resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
    );

    // Hosts + fakeip allocation/reverse.
    let ips = engine
        .resolve_domain("host.test", Some("hosts"), None, "in", false)
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    let ips = engine
        .resolve_domain("app.fake.test", None, None, "in", false)
        .await
        .unwrap();
    assert!(matches!(ips[0], IpAddr::V4(ip) if ip.octets()[0] == 198));
    // FakeIP HTTPS/SVCB: empty NOERROR, not an error
    // (official 98d6c00).
    for qtype in [65u16, 64] {
        let resp = engine
            .dns_exchange(&Message::query(7, "app.fake.test", qtype), "in")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 0, "qtype {qtype}");
        assert!(resp.answers.is_empty(), "qtype {qtype}");
    }

    // Domain target through mixed inbound + selector + direct (DNS layer).
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let host = b"echo.test";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "domain dial failed: {head:?}");
    stream.write_all(b"dns-echo").await.unwrap();
    let mut got = [0u8; 8];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"dns-echo");

    // hijack-dns: SOCKS to 8.8.8.8:53, framed query in, framed answer out.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    stream.read_exact(&mut resp).await.unwrap();
    stream
        .write_all(&[0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0, 53])
        .await
        .unwrap();
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00);
    let query = Message::query(0x4242, "echo.test", TYPE_A).encode();
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&query).await.unwrap();
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await.unwrap();
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut buf).await.unwrap();
    let resp = Message::decode(&buf).unwrap();
    assert_eq!(resp.id, 0x4242);
    assert_eq!(
        resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
}

#[tokio::test]
async fn dns_config_unimplemented_listed() {
    // quic server + evaluate action are implemented now.
    assert!(option::parse(
        r#"{"dns":{"servers":[{"type":"quic","tag":"q","server":"1.1.1.1"}],
                   "rules":[{"domain":"a.test","action":"evaluate","server":"q"}]},
            "outbounds":[{"type":"direct","tag":"direct"}]}"#
    )
    .is_ok());
    // Unknown server types still error explicitly.
    let err = option::parse(
        r#"{"dns":{"servers":[{"type":"nosuch","tag":"q","server":"1.1.1.1"}]},
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("nosuch"), "{err}");
}

/// Real UDP loopback: sandbox forbids UDP sendto, so this runs in CI as a
/// mandatory gated step (missing env var panics instead of skipping).
#[tokio::test]
#[ignore]
async fn udp_dns_real_loopback() {
    assert_eq!(
        std::env::var("SINGBOX_RUST_UDP_TESTS").as_deref(),
        Ok("1"),
        "SINGBOX_RUST_UDP_TESTS=1 required for real UDP test"
    );
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let counter = received.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let query = Message::decode(&buf[..n]).unwrap();
            assert_eq!(query.questions[0].name, "udp.test");
            let mut resp = query.response_to(0);
            resp.answers
                .push(Record::a("udp.test", 300, Ipv4Addr::new(127, 0, 0, 1)));
            upstream.send_to(&resp.encode(), peer).await.unwrap();
        }
    });
    let json = format!(
        r#"{{
          "dns": {{"servers": [{{"type":"udp","tag":"u","server":"127.0.0.1","server_port":{}}}],
                   "final": "u", "strategy": "ipv4_only"}},
          "outbounds": [{{"type":"direct","tag":"direct"}}]
        }}"#,
        upstream_addr.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let ips = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        engine.resolve_domain("udp.test", None, None, "in", false),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    assert!(
        received.load(Ordering::SeqCst) >= 1,
        "upstream must receive UDP datagram"
    );
}

#[tokio::test]
async fn dns_reject_methods_drop_and_rcode() {
    // DNS reject (option/rule_action.go DNSRejectActionOptions):
    // default replies REFUSED (or the configured rcode), drop
    // discards the query.
    let json = r#"{
      "dns": {
        "servers": [{"type":"hosts","tag":"hosts",
                     "predefined":{"host.test":["127.0.0.1"]}}],
        "rules": [
          {"domain":"drop.test","action":"reject","method":"drop"},
          {"domain":"nx.test","action":"reject","rcode":"NXDOMAIN"},
          {"domain":"refused.test","action":"reject"}
        ],
        "final": "hosts"
      },
      "outbounds": [{"type":"direct","tag":"direct"}]
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let error = engine
        .dns_exchange(&Message::query(1, "drop.test", TYPE_A), "in")
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("dropped by reject rule"), "{error}");
    let resp = engine
        .dns_exchange(&Message::query(2, "nx.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 3);
    let resp = engine
        .dns_exchange(&Message::query(3, "refused.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 5);
}

#[tokio::test]
async fn domain_strategy_ordering_and_filtering() {
    // constant/dns.go DomainStrategy via resolve_domain: prefer_*
    // orders families, *_only filters, dns.strategy is fallback.
    let json = r#"{
      "dns": {
        "servers": [{"type":"hosts","tag":"hosts",
                     "predefined":{"dual.test":["192.0.2.1","2001:db8::1","192.0.2.2","2001:db8::2"]}}],
        "final": "hosts",
        "strategy": "prefer_ipv6"
      },
      "outbounds": [{"type":"direct","tag":"direct","domain_strategy":"ipv4_only"}],
      "route": {"default_domain_resolver":"hosts","final":"direct"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let v4: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
    let v6: Vec<IpAddr> = vec![
        "2001:db8::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
    ];
    // dns.strategy fallback.
    assert_eq!(
        engine
            .resolve_domain("dual.test", Some("hosts"), None, "in", true)
            .await
            .unwrap(),
        [v6.clone(), v4.clone()].concat()
    );
    for (strategy, want) in [
        ("prefer_ipv4", [v4.clone(), v6.clone()].concat()),
        ("prefer_ipv6", [v6.clone(), v4.clone()].concat()),
        ("ipv4_only", v4.clone()),
        ("ipv6_only", v6.clone()),
        ("as_is", [v4.clone(), v6.clone()].concat()),
    ] {
        assert_eq!(
            engine
                .resolve_domain("dual.test", Some("hosts"), Some(strategy), "in", true)
                .await
                .unwrap(),
            want,
            "{strategy}"
        );
    }
}

#[tokio::test]
async fn fakeip_cache_not_served_to_real_resolution_and_dial_maps_back() {
    let echo = echo_server().await;
    let (upstream, _count) = fake_dns_tcp(Ipv4Addr::new(127, 0, 0, 1)).await;
    let json = format!(
        r#"{{
          "dns": {{
            "servers": [
              {{"type":"tcp","tag":"real","server":"127.0.0.1","server_port":{}}},
              {{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}}
            ],
            "rules": [{{"domain_suffix":"fake.test","server":"fake"}}],
            "final": "real",
            "strategy": "ipv4_only"
          }},
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "route": {{"final": "direct", "default_domain_resolver": "real"}}
        }}"#,
        upstream.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();

    // App-facing query allocates a fake address.
    let fake = engine
        .resolve_domain("app.fake.test", None, None, "in", false)
        .await
        .unwrap();
    assert!(
        matches!(fake[0], IpAddr::V4(ip) if ip.octets()[0] == 198),
        "{fake:?}"
    );
    // Real resolution (direct dial / route resolve) must not be
    // served the cached fake address.
    let real = engine
        .resolve_domain("app.fake.test", None, None, "in", true)
        .await
        .unwrap();
    assert_eq!(real, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);

    // Dialing the fake address routes by the mapped domain and
    // reaches the echo server through direct.
    let target = singbox::Target {
        host: fake[0].to_string(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "tun-in".into(),
        meta: Default::default(),
    };
    let mut stream = engine.dial(&target).await.unwrap();
    stream.write_all(b"fakeip-echo").await.unwrap();
    let mut got = [0u8; 11];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"fakeip-echo");

    // An unmapped fake address fails fast with the reason
    // instead of dialing it literally until timeout.
    let target = singbox::Target {
        host: "198.18.9.9".into(),
        port: echo.port(),
        network: "tcp".into(),
        inbound: "tun-in".into(),
        meta: Default::default(),
    };
    let error = match engine.dial(&target).await {
        Ok(_) => panic!("unmapped fakeip dial must fail"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("no domain mapping"), "{error}");
}

/// UDP upstream that counts queries and answers after a delay
/// with the given rcode (or never, when `rcode` is None).
async fn counting_udp_dns(rcode: Option<u16>) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let Some(rcode) = rcode else {
                continue;
            };
            let query = Message::decode(&buf[..n]).unwrap();
            let mut resp = query.response_to(rcode);
            if rcode == 0 {
                resp.answers.push(Record::a(
                    &query.questions[0].name,
                    300,
                    Ipv4Addr::new(127, 0, 0, 1),
                ));
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let _ = socket.send_to(&resp.encode(), peer).await;
        }
    });
    (addr, count)
}

#[tokio::test]
async fn dns_singleflight_and_failure_retry() {
    // Concurrent identical queries share one upstream exchange.
    let (upstream, count) = counting_udp_dns(Some(0)).await;
    let json = format!(
        r#"{{"dns":{{"servers":[{{"type":"udp","tag":"up","server":"127.0.0.1","server_port":{}}}],
                    "final":"up","strategy":"ipv4_only","timeout":"5s"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#,
        upstream.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let (a, b) = tokio::join!(
        engine.resolve_domain("one.test", None, None, "in", true),
        engine.resolve_domain("one.test", None, None, "in", true),
    );
    assert_eq!(a.unwrap(), vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    assert_eq!(b.unwrap(), vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "singleflight must coalesce"
    );

    // A dead upstream: failures are not cached (official
    // dns/client.go stores only NOERROR/NXDOMAIN), so the
    // next identical lookup exchanges upstream again and
    // pays the timeout again.
    let (dead, dead_count) = counting_udp_dns(None).await;
    let json = format!(
        r#"{{"dns":{{"servers":[{{"type":"udp","tag":"up","server":"127.0.0.1","server_port":{}}}],
                    "final":"up","strategy":"ipv4_only","timeout":"400ms"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#,
        dead.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    assert!(engine
        .resolve_domain("dead.test", None, None, "in", true)
        .await
        .is_err());
    let started = std::time::Instant::now();
    let error = engine
        .resolve_domain("dead.test", None, None, "in", true)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(300),
        "retry must pay the upstream timeout again: {error}"
    );
    assert!(!error.contains("negative cache"), "{error}");
    assert_eq!(
        dead_count.load(Ordering::SeqCst),
        2,
        "failure must not be negative-cached; retry hits upstream"
    );

    // SERVFAIL is not cached either: an immediate repeat
    // query exchanges upstream again.
    let (servfail, servfail_count) = counting_udp_dns(Some(2)).await;
    let json = format!(
        r#"{{"dns":{{"servers":[{{"type":"udp","tag":"up","server":"127.0.0.1","server_port":{}}}],
                    "final":"up","strategy":"ipv4_only","timeout":"5s"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#,
        servfail.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    for id in [1, 2] {
        let resp = engine
            .dns_exchange(&Message::query(id, "servfail.test", TYPE_A), "in")
            .await
            .unwrap();
        assert_eq!(resp.rcode(), 2);
    }
    assert_eq!(
        servfail_count.load(Ordering::SeqCst),
        2,
        "SERVFAIL must not be negative-cached; retry hits upstream"
    );
}

#[tokio::test]
async fn dns_singleflight_follower_retries_after_leader_failure() {
    // TCP upstream that accepts and immediately drops: the
    // leader fails fast, and the concurrent follower retries
    // upstream itself (official cacheLock loop) instead of
    // inheriting the leader's error.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = accepts.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let json = format!(
        r#"{{"dns":{{"servers":[{{"type":"tcp","tag":"up","server":"127.0.0.1","server_port":{}}}],
                    "final":"up","strategy":"ipv4_only","timeout":"5s"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#,
        addr.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let (a, b) = tokio::join!(
        engine.resolve_domain("drop.test", None, None, "in", true),
        engine.resolve_domain("drop.test", None, None, "in", true),
    );
    assert!(a.is_err());
    assert!(b.is_err());
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "follower must retry upstream after the leader fails"
    );
}

#[tokio::test]
async fn dns_singleflight_respects_disable_cache_and_non_simple() {
    // A2: official dns/client.go beginExchange dedups only
    // when !disableCache and the request is simple; otherwise
    // every concurrent query exchanges upstream itself.
    // Delayed TCP upstream (sandbox UDP is unreliable).
    async fn delayed_tcp_dns() -> (SocketAddr, Arc<AtomicUsize>) {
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
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                    if stream.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let query = Message::decode(&buf).unwrap();
                    let mut resp = query.response_to(0);
                    resp.answers.push(Record::a(
                        &query.questions[0].name,
                        300,
                        Ipv4Addr::new(127, 0, 0, 1),
                    ));
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    let payload = resp.encode();
                    let _ = stream
                        .write_all(&(payload.len() as u16).to_be_bytes())
                        .await;
                    let _ = stream.write_all(&payload).await;
                });
            }
        });
        (addr, count)
    }
    let (upstream, count) = delayed_tcp_dns().await;
    let json = format!(
        r#"{{"dns":{{"servers":[{{"type":"tcp","tag":"up","server":"127.0.0.1","server_port":{}}}],
                    "final":"up","strategy":"ipv4_only","timeout":"5s","disable_cache":true}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#,
        upstream.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let (a, b) = tokio::join!(
        engine.resolve_domain("nocache.test", None, None, "in", true),
        engine.resolve_domain("nocache.test", None, None, "in", true),
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(
        count.load(Ordering::SeqCst),
        2,
        "disable_cache must bypass singleflight dedup"
    );

    // Non-simple request (DO bit set): no dedup either, even
    // with the cache enabled.
    let (upstream, count) = delayed_tcp_dns().await;
    let json = format!(
        r#"{{"dns":{{"servers":[{{"type":"tcp","tag":"up","server":"127.0.0.1","server_port":{}}}],
                    "final":"up","strategy":"ipv4_only","timeout":"5s"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct"}}}}"#,
        upstream.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let mut query = Message::query(7, "do.test", TYPE_A);
    query.edns = Some(Edns {
        udp_size: 1232,
        flags: 0x8000,
        ..Default::default()
    });
    let (a, b) = tokio::join!(
        engine.dns_exchange(&query, "in"),
        engine.dns_exchange(&query, "in"),
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(
        count.load(Ordering::SeqCst),
        2,
        "non-simple request must bypass singleflight dedup"
    );
}

/// Provider node domains can answer A with a bare CNAME and no
/// address records (AliDNS DoH); resolve_domain must chase the
/// chain through the same default_domain_resolver server
/// instead of failing the dial with "no addresses".
#[tokio::test]
async fn dns_resolve_domain_chases_bare_cname() {
    // TCP upstream: sandbox forbids UDP sendto.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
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
                    let query = Message::decode(&buf).unwrap();
                    let name = query.questions[0].name.clone();
                    let mut resp = query.response_to(0);
                    match name.as_str() {
                        "node.test" => {
                            resp.answers
                                .push(Record::cname("node.test", 300, "target.test"))
                        }
                        "loop-a.test" => {
                            resp.answers
                                .push(Record::cname("loop-a.test", 300, "loop-b.test"))
                        }
                        "loop-b.test" => {
                            resp.answers
                                .push(Record::cname("loop-b.test", 300, "loop-a.test"))
                        }
                        "target.test" if query.questions[0].qtype == TYPE_A => {
                            resp.answers.push(Record::a(
                                "target.test",
                                300,
                                Ipv4Addr::new(127, 0, 0, 1),
                            ));
                        }
                        _ => {}
                    }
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
    let json = format!(
        r#"{{"dns":{{"servers":[{{"type":"tcp","tag":"ali","server":"127.0.0.1","server_port":{}}},
                               {{"type":"fakeip","tag":"remote","inet4_range":"198.18.0.0/15"}}],
                    "rules":[{{"query_type":["A","AAAA"],"server":"remote"}}],
                    "strategy":"ipv4_only"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"final":"direct","default_domain_resolver":"ali"}}}}"#,
        addr.port()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    // Same call shape connect_server makes for a node server
    // domain: default resolver tag + skip_fakeip.
    let ips = engine
        .resolve_domain("node.test", Some("ali"), None, "mixed_in", true)
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]);
    let error = engine
        .resolve_domain("loop-a.test", Some("ali"), None, "mixed_in", true)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("CNAME loop"), "{error}");
}

#[tokio::test]
async fn dns_detour_no_breaker_each_query_dials() {
    // Blackhole HTTP proxy: accepts, never answers CONNECT.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = accepts.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _stream = stream;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });
    let json = format!(
        r#"{{
          "dns": {{
            "servers": [{{"type":"https","tag":"doh","server":"127.0.0.1","server_port":443,"detour":"lan"}}],
            "final": "doh",
            "timeout": "600ms"
          }},
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"http","tag":"lan","server":"127.0.0.1","server_port":{}}}
          ],
          "route": {{"final": "direct"}}
        }}"#,
        proxy_addr.port()
    );
    let engine = Arc::new(Engine::new(option::parse(&json).unwrap()));
    // No circuit breaker (official dials per exchange):
    // concurrent queries for different names each dial the
    // dead detour themselves.
    let started = std::time::Instant::now();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let engine = engine.clone();
        tasks.push(tokio::spawn(async move {
            engine
                .dns_exchange(&Message::query(i, &format!("n{i}.test"), TYPE_A), "in")
                .await
                .map_err(|e| e.to_string())
        }));
    }
    for task in tasks {
        assert!(task.await.unwrap().is_err());
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        8,
        "every concurrent query must dial the detour itself"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    // A later query dials again and pays the timeout again:
    // no cooldown fast-fail.
    let started = std::time::Instant::now();
    let error = engine
        .dns_exchange(&Message::query(99, "later.test", TYPE_A), "in")
        .await
        .unwrap_err()
        .to_string();
    assert!(!error.contains("circuit"), "unexpected error: {error}");
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(400),
        "retry must pay the dial timeout again: {error}"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 9);
}

/// Fake TLS DNS upstream (DoT framed or DoH HTTP/1.1) with a
/// self-signed localhost cert; records negotiated ALPN.
async fn fake_tls_dns(
    doh: bool,
) -> (
    SocketAddr,
    String,
    Arc<std::sync::Mutex<Vec<Option<String>>>>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    config.alpn_protocols = vec![b"dot".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let negotiated = Arc::new(std::sync::Mutex::new(Vec::new()));
    let negotiated_out = negotiated.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let negotiated = negotiated.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                negotiated.lock().unwrap().push(
                    tls.get_ref()
                        .1
                        .alpn_protocol()
                        .map(|proto| String::from_utf8_lossy(proto).into_owned()),
                );
                if doh {
                    // Read headers, then Content-Length body.
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let body = loop {
                        let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
                        if let Some(split) = split {
                            let head = String::from_utf8_lossy(&raw[..split]).into_owned();
                            let len = head
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if raw.len() >= split + 4 + len {
                                break raw[split + 4..split + 4 + len].to_vec();
                            }
                        }
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => raw.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let query = Message::decode(&body).unwrap();
                    let mut resp = query.response_to(0);
                    if query.questions[0].qtype == TYPE_A {
                        resp.answers.push(Record::a(
                            &query.questions[0].name,
                            300,
                            Ipv4Addr::new(127, 0, 0, 9),
                        ));
                    }
                    let payload = resp.encode();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(&payload).await;
                } else {
                    loop {
                        let mut len = [0u8; 2];
                        if tls.read_exact(&mut len).await.is_err() {
                            break;
                        }
                        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                        if tls.read_exact(&mut buf).await.is_err() {
                            break;
                        }
                        let query = Message::decode(&buf).unwrap();
                        let mut resp = query.response_to(0);
                        if query.questions[0].qtype == TYPE_A {
                            resp.answers.push(Record::a(
                                &query.questions[0].name,
                                300,
                                Ipv4Addr::new(127, 0, 0, 9),
                            ));
                        }
                        let payload = resp.encode();
                        if tls
                            .write_all(&(payload.len() as u16).to_be_bytes())
                            .await
                            .is_err()
                            || tls.write_all(&payload).await.is_err()
                        {
                            break;
                        }
                    }
                }
            });
        }
    });
    (addr, cert_pem, negotiated_out)
}

/// D5: tls/https DNS servers take the full
/// OutboundTLSOptions — custom ALPN, certificate roots,
/// server_name, min_version and insecure all reach the
/// handshake; quic/h3 reject uTLS explicitly (no STDConfig
/// upstream).
#[tokio::test]
async fn dns_tls_full_subfields_handshake() {
    let (dot_addr, cert_pem, dot_alpn) = fake_tls_dns(false).await;
    let cert_json = serde_json::to_string(&cert_pem).unwrap();
    let engine = Engine::new(
        option::parse(&format!(
            r#"{{"dns":{{"servers":[{{"type":"tls","tag":"dot","server":"127.0.0.1",
                "server_port":{},
                "tls":{{"server_name":"localhost","alpn":["dot"],
                        "min_version":"1.3","certificate":[{cert_json}]}}}}],
                "final":"dot"}},
              "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
            dot_addr.port()
        ))
        .unwrap(),
    );
    let ips = engine
        .resolve_domain("dot.test", None, None, "in", false)
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9))]);
    assert!(
        !dot_alpn.lock().unwrap().is_empty()
            && dot_alpn
                .lock()
                .unwrap()
                .iter()
                .all(|alpn| alpn.as_deref() == Some("dot")),
        "user tls.alpn must be offered on DoT: {:?}",
        dot_alpn.lock().unwrap()
    );

    // Without certificate/insecure the self-signed cert is
    // rejected; insecure:true accepts it.
    for (tls, ok) in [
        (r#"{"server_name":"localhost"}"#, false),
        (r#"{"server_name":"localhost","insecure":true}"#, true),
    ] {
        let engine = Engine::new(
            option::parse(&format!(
                r#"{{"dns":{{"servers":[{{"type":"tls","tag":"dot","server":"127.0.0.1",
                    "server_port":{},"tls":{tls}}}],"final":"dot"}},
                  "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
                dot_addr.port()
            ))
            .unwrap(),
        );
        let result = engine
            .resolve_domain("dot2.test", None, None, "in", false)
            .await;
        assert_eq!(result.is_ok(), ok, "tls {tls}: {result:?}");
    }

    // DoH with user ALPN http/1.1 only (no h2 default) and
    // certificate roots.
    let (doh_addr, cert_pem, doh_alpn) = fake_tls_dns(true).await;
    let cert_json = serde_json::to_string(&cert_pem).unwrap();
    let engine = Engine::new(
        option::parse(&format!(
            r#"{{"dns":{{"servers":[{{"type":"https","tag":"doh","server":"127.0.0.1",
                "server_port":{},
                "tls":{{"server_name":"localhost","alpn":["http/1.1"],
                        "certificate":[{cert_json}]}}}}],
                "final":"doh"}},
              "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#,
            doh_addr.port()
        ))
        .unwrap(),
    );
    let ips = engine
        .resolve_domain("doh.test", None, None, "in", false)
        .await
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9))]);
    assert!(
        !doh_alpn.lock().unwrap().is_empty()
            && doh_alpn
                .lock()
                .unwrap()
                .iter()
                .all(|alpn| alpn.as_deref() == Some("http/1.1")),
        "user tls.alpn must be offered on DoH: {:?}",
        doh_alpn.lock().unwrap()
    );

    // quic/h3 + utls: explicit error naming the field,
    // before any UDP traffic.
    for ty in ["quic", "h3"] {
        let engine = Engine::new(
            option::parse(&format!(
                r#"{{"dns":{{"servers":[{{"type":"{ty}","tag":"q","server":"127.0.0.1",
                    "tls":{{"server_name":"localhost","insecure":true,
                            "utls":{{"enabled":true,"fingerprint":"chrome"}}}}}}],
                    "final":"q"}},
                  "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
            ))
            .unwrap(),
        );
        let err = engine
            .resolve_domain("q.test", None, None, "in", false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("utls"), "{ty}: {err}");
    }
}

/// DoH upstream whose first connection answers one request
/// (keep-alive, so the client pools it) and then stalls
/// forever on the next request over that connection —
/// a silently dead pooled connection. Fresh connections
/// answer normally.
async fn fake_doh_stalling_pooled() -> SocketAddr {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_seq = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let conn_id = conn_seq.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut requests = 0usize;
                loop {
                    // Read one HTTP request (headers + body).
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let body = loop {
                        let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
                        if let Some(split) = split {
                            let head = String::from_utf8_lossy(&raw[..split]).into_owned();
                            let len = head
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if raw.len() >= split + 4 + len {
                                break raw[split + 4..split + 4 + len].to_vec();
                            }
                        }
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => raw.extend_from_slice(&chunk[..n]),
                        }
                    };
                    requests += 1;
                    if conn_id == 0 && requests > 1 {
                        // Dead pooled connection: never answer.
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                        return;
                    }
                    let query = Message::decode(&body).unwrap();
                    let mut resp = query.response_to(0);
                    if query.questions[0].qtype == TYPE_A {
                        resp.answers.push(Record::a(
                            &query.questions[0].name,
                            300,
                            Ipv4Addr::new(127, 0, 0, 9),
                        ));
                    }
                    let payload = resp.encode();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                        payload.len()
                    );
                    if tls.write_all(head.as_bytes()).await.is_err()
                        || tls.write_all(&payload).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn dns_group_https_member_recovers_from_dead_pooled_connection() {
    // Group race (dns/transport/group.go): whichever member
    // works wins. The good member's detour works, but its
    // pooled DoH connection silently died; the bad member's
    // detour blackholes. The pooled attempt must not consume
    // the whole exchange deadline — the fresh-connection
    // retry has to run and win the race.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _stream = stream;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });
    let doh_addr = fake_doh_stalling_pooled().await;
    let json = format!(
        r#"{{
          "dns": {{
            "servers": [
              {{"type":"group","tag":"dns-proxy","servers":["good","bad"]}},
              {{"type":"https","tag":"good","server":"127.0.0.1","server_port":{},
               "detour":"wifi","tls":{{"server_name":"localhost","insecure":true}}}},
              {{"type":"https","tag":"bad","server":"127.0.0.1","server_port":443,
               "detour":"foreign","tls":{{"server_name":"localhost","insecure":true}}}}
            ],
            "final": "dns-proxy",
            "disable_cache": true,
            "timeout": "2s"
          }},
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"wifi","outbounds":["direct"],"default":"direct"}},
            {{"type":"http","tag":"lan","server":"127.0.0.1","server_port":{}}},
            {{"type":"selector","tag":"foreign","outbounds":["lan"],"default":"lan"}}
          ],
          "route": {{"final": "direct"}}
        }}"#,
        doh_addr.port(),
        proxy_addr.port()
    );
    let engine = Arc::new(Engine::new(option::parse(&json).unwrap()));
    // Prime the pool: good member wins, connection pooled.
    let resp = engine
        .dns_exchange(&Message::query(1, "prime.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(resp.answers.len(), 1);
    // Second query reuses the now-dead pooled connection.
    let started = std::time::Instant::now();
    let resp = engine
        .dns_exchange(&Message::query(2, "second.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(resp.answers.len(), 1);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(1800),
        "fresh retry must win inside the deadline: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn dns_doh_h2_slow_stream_keeps_deadline_and_reset_still_retries() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (seen, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        for connection in 1..=2 {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let mut h2 = h2::server::handshake(tls).await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                while let Some(Ok((request, mut reply))) = h2.accept().await {
                    let mut body = request.into_body();
                    let mut wire = Vec::new();
                    while let Some(chunk) = body.data().await {
                        wire.extend_from_slice(&chunk.unwrap());
                    }
                    let query = Message::decode(&wire).unwrap();
                    let name = query.questions[0].name.trim_end_matches('.');
                    seen.send((connection, name.to_owned())).unwrap();
                    if name == "reset.test" && connection == 1 {
                        reply.send_reset(h2::Reason::CANCEL);
                        continue;
                    }
                    let mut answer = query.response_to(0);
                    answer
                        .answers
                        .push(Record::a(name, 60, Ipv4Addr::LOCALHOST));
                    let slow = name == "slow.test";
                    tokio::spawn(async move {
                        if slow {
                            tokio::time::sleep(std::time::Duration::from_millis(255)).await;
                        }
                        let response = http::Response::builder()
                            .header("content-type", "application/dns-message")
                            .body(())
                            .unwrap();
                        if let Ok(mut stream) = reply.send_response(response, false) {
                            let _ = stream.send_data(bytes::Bytes::from(answer.encode()), true);
                        }
                    });
                }
            });
        }
    });
    let config = serde_json::json!({
        "dns": {"servers":[{"type":"https","tag":"up","server":"127.0.0.1",
            "server_port":port,"tls":{"server_name":"localhost","certificate":[cert.cert.pem()]}}],
            "final":"up","timeout":"400ms"},
        "outbounds":[{"type":"direct","tag":"direct"}]
    });
    let engine = Arc::new(Engine::new(option::parse(&config.to_string()).unwrap()));
    for (id, name) in [(1, "prime.test"), (2, "slow.test"), (3, "reset.test")] {
        let result = engine
            .dns_exchange(&Message::query(id, name, TYPE_A), "in")
            .await
            .unwrap();
        assert_eq!(result.answers.len(), 1, "{name}");
        assert_eq!(requests.try_recv().unwrap(), (1, name.to_owned()));
        if name == "reset.test" {
            assert_eq!(requests.try_recv().unwrap(), (2, name.to_owned()));
        }
        assert!(requests.try_recv().is_err(), "unexpected replay of {name}");
    }
    server.await.unwrap();
}

// Hold one real HTTP CONNECT open while another DoH exchange queues
// for the same pool key. Distinct names bypass DNS cache coalescing.
async fn doh_gate_fixture() -> (Arc<Engine>, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let json = serde_json::json!({
        "dns": {
            "servers": [{"type":"https", "tag":"doh", "server":"127.0.0.1", "detour":"proxy"}],
            "final":"doh", "timeout":"3s"
        },
        "outbounds": [
            {"type":"direct", "tag":"direct"},
            {"type":"http", "tag":"proxy", "server":"127.0.0.1",
             "server_port":listener.local_addr().unwrap().port()}
        ],
        "route":{"final":"direct"}
    });
    let engine = Engine::new(option::parse(&json.to_string()).unwrap());
    (engine, listener)
}

async fn doh_gate_query(engine: &Arc<Engine>, name: &str) -> String {
    engine
        .dns_exchange(&Message::query(1, name, TYPE_A), "in")
        .await
        .unwrap_err()
        .to_string()
}

async fn doh_gate_connect(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        assert!(request.len() < 4096);
        request.push(stream.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n"));
    stream
}

#[tokio::test]
async fn dns_doh_cancelled_leader_releases_queued_exchange() {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (engine, listener) = doh_gate_fixture().await;
        let mut leader = Box::pin(doh_gate_query(&engine, "leader.test"));
        let mut first = tokio::select! {
            stream = doh_gate_connect(&listener) => stream,
            err = &mut leader => panic!("leader ended early: {err}"),
        };
        let mut follower = Box::pin(doh_gate_query(&engine, "next.test"));
        // Poll to Pending before dropping the leader, without a timer race.
        tokio::select! {
            biased;
            err = &mut follower => panic!("follower ended early: {err}"),
            _ = std::future::ready(()) => {}
        }
        drop(leader);
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        let (error, ()) = tokio::join!(follower, async {
            let mut second = doh_gate_connect(&listener).await;
            second
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await
                .unwrap();
        });
        assert!(error.contains("502"), "{error}");
    })
    .await
    .expect("cancelling the leader must wake a queued request");
}

#[tokio::test]
async fn dns_doh_cancelled_waiter_preserves_leader_and_next_waiter() {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (engine, listener) = doh_gate_fixture().await;
        let mut leader = Box::pin(doh_gate_query(&engine, "leader.test"));
        let mut first = tokio::select! {
            stream = doh_gate_connect(&listener) => stream,
            err = &mut leader => panic!("leader ended early: {err}"),
        };
        let mut cancelled = Box::pin(doh_gate_query(&engine, "cancel.test"));
        let mut survivor = Box::pin(doh_gate_query(&engine, "survive.test"));
        tokio::select! {
            biased;
            err = &mut cancelled => panic!("waiter ended early: {err}"),
            err = &mut survivor => panic!("survivor ended early: {err}"),
            _ = std::future::ready(()) => {}
        }
        drop(cancelled);
        first
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            .await
            .unwrap();
        let (error, next, ()) = tokio::join!(leader, survivor, async {
            let mut second = doh_gate_connect(&listener).await;
            second
                .write_all(b"HTTP/1.1 503 Unavailable\r\n\r\n")
                .await
                .unwrap();
        });
        assert!(error.contains("502"), "{error}");
        assert!(next.contains("503"), "{next}");
    })
    .await
    .expect("a dropped waiter must not strand the next one");
}

// Batch 73. Polling a waiter to Pending is a barrier, not a timing guess.
async fn poll_dns_waiter<F: std::future::Future>(mut future: std::pin::Pin<&mut F>) {
    tokio::select! {
        biased;
        _ = &mut future => panic!("request finished before the barrier"),
        _ = std::future::ready(()) => {}
    }
}

#[tokio::test]
async fn batch73_singleflight_cancelled_leader_hands_off_same_question() {
    let (engine, listener) = doh_gate_fixture().await;
    let mut leader = Box::pin(doh_gate_query(&engine, "same.test"));
    let _held = tokio::select! {
        stream = doh_gate_connect(&listener) => stream,
        e = &mut leader => panic!("{e}"),
    };
    let mut follower = Box::pin(doh_gate_query(&engine, "same.test"));
    poll_dns_waiter(follower.as_mut()).await;
    let state = &engine.dns_router().dns_state;
    assert_eq!(state.bounded_stats().singleflight_followers, 1);
    drop(leader);
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        let (err, ()) = tokio::join!(follower, async {
            doh_gate_connect(&listener)
                .await
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await
                .unwrap();
        });
        assert!(err.contains("502"), "{err}");
    })
    .await
    .expect("a cancelled leader stranded its same-question follower");
    assert_eq!(state.bounded_stats().singleflight_inflight, 0);
}

#[tokio::test]
async fn batch73_cancelled_follower_returns_its_slot() {
    let (engine, listener) = doh_gate_fixture().await;
    let mut leader = Box::pin(doh_gate_query(&engine, "slot.test"));
    let _held = tokio::select! {
        stream = doh_gate_connect(&listener) => stream,
        e = &mut leader => panic!("{e}"),
    };
    let state = &engine.dns_router().dns_state;
    for _ in 0..80 {
        let mut follower = Box::pin(doh_gate_query(&engine, "slot.test"));
        poll_dns_waiter(follower.as_mut()).await;
        assert_eq!(state.bounded_stats().singleflight_followers, 1);
        drop(follower);
        assert_eq!(state.bounded_stats().singleflight_followers, 0);
    }
    assert_eq!(state.bounded_stats().singleflight_inflight, 1);
    assert_eq!(state.bounded_stats().follower_overflow, 0);
}

#[tokio::test]
async fn batch73_detour_bootstrap_loop_fails_before_gate_or_flight_wait() {
    for server in ["up", "dns-proxy"] {
        let json = serde_json::json!({
            "dns":{"servers":[
                {"type":"https","tag":"up","server":"127.0.0.1","detour":"via"},
                {"type":"group","tag":"dns-proxy","servers":["up"]}],
                "strategy":"ipv4_only","final":server,"timeout":"3s"},
            "outbounds":[{"type":"http","tag":"via","server":"bootstrap.test","server_port":443,"domain_resolver":server}],
            "route":{"default_domain_resolver":server}
        });
        let engine = Engine::new(option::parse(&json.to_string()).unwrap());
        for name in ["outer.test", "bootstrap.test"] {
            let err = tokio::time::timeout(
                std::time::Duration::from_millis(700),
                doh_gate_query(&engine, name),
            )
            .await
            .expect("self-wait instead of explicit cycle");
            assert!(err.contains("loopback"), "{err}");
            assert_eq!(
                engine
                    .dns_router()
                    .dns_state
                    .bounded_stats()
                    .singleflight_inflight,
                0
            );
        }
    }
}

#[tokio::test]
async fn batch73_doh_stalled_connect_has_bounded_second_chance() {
    let (engine, listener) = doh_gate_fixture().await;
    let mut leader = Box::pin(doh_gate_query(&engine, "stalled.test"));
    let _held = tokio::select! {
        stream = doh_gate_connect(&listener) => stream,
        e = &mut leader => panic!("{e}"),
    };
    let mut peers = Vec::new();
    for i in 0..12 {
        let engine = engine.clone();
        peers.push(tokio::spawn(async move {
            doh_gate_query(&engine, &format!("peer{i}.test")).await
        }));
    }
    let mut spare = tokio::time::timeout(
        std::time::Duration::from_millis(1800),
        doh_gate_connect(&listener),
    )
    .await
    .expect("one stalled connect monopolized all queries");
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(120), listener.accept())
            .await
            .is_err(),
        "waiters fanned out beyond two dials"
    );
    spare
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_millis(500), async {
        while !peers.iter().any(|p| p.is_finished()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for p in peers {
        if p.is_finished() {
            assert!(p.await.unwrap().contains("502"));
        } else {
            p.abort();
        }
    }
}

#[tokio::test]
async fn batch73_doh_detour_uses_explicit_resolver_and_preserves_implicit_host() {
    let (addr, hits) = fake_dns_tcp(Ipv4Addr::LOCALHOST).await;
    for explicit in [true, false] {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut up =
            serde_json::json!({"type":"https","tag":"up","server":"upstream.test","detour":"hop"});
        if explicit {
            up["domain_resolver"] = serde_json::json!({"server":"boot","strategy":"ipv4_only"});
        }
        let cfg = serde_json::json!({"dns":{"servers":[up,{"type":"tcp","tag":"boot","server":"127.0.0.1","server_port":addr.port()}],"final":"up","timeout":"2s"},
            "outbounds":[{"type":"http","tag":"hop","server":"127.0.0.1","server_port":proxy.local_addr().unwrap().port()}]});
        let engine = Engine::new(option::parse(&cfg.to_string()).unwrap());
        let (error, ()) = tokio::join!(doh_gate_query(&engine, "target.test"), async {
            let (mut stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(1), proxy.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let mut line = Vec::new();
            while !line.ends_with(b"\r\n\r\n") {
                assert!(line.len() < 4096);
                line.push(stream.read_u8().await.unwrap());
            }
            let host = if explicit {
                "127.0.0.1"
            } else {
                "upstream.test"
            };
            assert!(
                line.starts_with(format!("CONNECT {host}:443 HTTP/1.1\r\n").as_bytes()),
                "wrong detour target, explicit={explicit}"
            );
            stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await
                .unwrap();
        });
        assert!(error.contains("502"), "{error}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn batch73_h1_reusable_response_populates_empty_pool() {
    let addr = fake_doh_stalling_pooled().await;
    let cfg = serde_json::json!({"dns":{"servers":[{"type":"https","tag":"up","server":"127.0.0.1","server_port":addr.port(),
        "tls":{"server_name":"localhost","insecure":true}}],"final":"up","timeout":"1s"}});
    let engine = Engine::new(option::parse(&cfg.to_string()).unwrap());
    for (id, name) in [(1, "prime-h1.test"), (2, "recover-h1.test")] {
        let resp = engine
            .dns_exchange(&Message::query(id, name, TYPE_A), "in")
            .await
            .unwrap();
        assert_eq!((resp.id, resp.answers.len()), (id, 1));
        assert_eq!(
            engine
                .dns_router()
                .dns_state
                .bounded_stats()
                .doh_idle_connections,
            1
        );
    }
}

#[tokio::test]
async fn batch73_h1_incomplete_body_is_not_an_answer() {
    let engine = Engine::new(option::parse("{}").unwrap());
    let body = Message::query(0, "frame.test", TYPE_A)
        .response_to(0)
        .encode();
    for header in [
        format!("Content-Length: {}", body.len() + 1),
        "Transfer-Encoding: chunked".into(),
    ] {
        let (stream, mut side) = tokio::io::duplex(4096);
        let mut stream: common::BoxStream = Box::pin(stream);
        side.write_all(format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        if header.starts_with("Transfer") {
            side.write_all(format!("{:x}\r\n", body.len()).as_bytes())
                .await
                .unwrap();
        }
        side.write_all(&body).await.unwrap();
        side.shutdown().await.unwrap();
        let resp = engine
            .dns_router()
            .https_round_trip(
                &mut stream,
                b"GET / HTTP/1.1\r\n\r\n",
                &dns::QueryCtx::basic("in"),
            )
            .await;
        assert!(resp.is_err(), "accepted truncated {header}");
    }
}

async fn batch73_h2_fixture() -> (
    Arc<Engine>,
    tokio::sync::mpsc::UnboundedReceiver<(usize, Message)>,
) {
    batch73_h2_server(false).await
}

async fn batch73_h2_server(
    group: bool,
) -> (
    Arc<Engine>,
    tokio::sync::mpsc::UnboundedReceiver<(usize, Message)>,
) {
    let timeout = if group { "1800ms" } else { "600ms" };
    let (engine, seen, _) = doh_test_server(group, timeout, 0).await;
    (engine, seen)
}

async fn doh_test_server(
    group: bool,
    timeout: &str,
    handshake_delay_ms: u64,
) -> (
    Arc<Engine>,
    tokio::sync::mpsc::UnboundedReceiver<(usize, Message)>,
    Arc<AtomicUsize>,
) {
    use std::time::Duration;
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        for id in 1..=usize::MAX {
            let (stream, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                if handshake_delay_ms != 0 {
                    tokio::time::sleep(Duration::from_millis(handshake_delay_ms)).await;
                }
                let tls = acceptor.accept(stream).await.unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let mut conn = h2::server::handshake(tls).await.unwrap();
                let mut held = Vec::new();
                while let Some(Ok((req, mut reply))) = conn.accept().await {
                    let mut body = req.into_body();
                    let mut data = Vec::new();
                    // HEADERS and DATA can arrive in separate TLS records.
                    // Continue driving the connection while awaiting DATA.
                    loop {
                        let part = tokio::select! {
                            biased;
                            part = body.data() => part,
                            _ = std::future::poll_fn(|cx| conn.poll_closed(cx)) => return,
                        };
                        let Some(chunk) = part else { break };
                        let chunk = chunk.unwrap();
                        body.flow_control().release_capacity(chunk.len()).unwrap();
                        data.extend_from_slice(&chunk);
                    }
                    let query = Message::decode(&data).unwrap();
                    tx.send((id, query.clone())).unwrap();
                    let name = query.questions[0].name.trim_end_matches('.');
                    if name == "stall.test" || (id == 1 && name.starts_with("blackhole")) {
                        held.push(reply);
                        continue;
                    }
                    match name {
                        "http-error.test" => {
                            reply
                                .send_response(
                                    http::Response::builder().status(503).body(()).unwrap(),
                                    true,
                                )
                                .unwrap();
                            continue;
                        }
                        "bad-dns.test" | "oversized.test" => {
                            let length = if name == "bad-dns.test" {
                                3
                            } else {
                                1024 * 1024 + 1
                            };
                            let mut stream =
                                reply.send_response(http::Response::new(()), false).unwrap();
                            stream
                                .send_data(bytes::Bytes::from(vec![0; length]), true)
                                .unwrap();
                            continue;
                        }
                        "stream-error.test" => {
                            reply.send_reset(h2::Reason::PROTOCOL_ERROR);
                            continue;
                        }
                        "cancel.test" if id == 1 => {
                            reply.send_reset(h2::Reason::CANCEL);
                            continue;
                        }
                        "lost.test" if id == 1 => {
                            conn.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                            let _ = std::future::poll_fn(|cx| conn.poll_closed(cx)).await;
                            return;
                        }
                        "late.test" if id > 1 => {
                            reply.send_reset(h2::Reason::CANCEL);
                            continue;
                        }
                        _ => {}
                    }
                    let mut answer = query.response_to(0);
                    if name == "echo.test" {
                        answer.flags &= !0x8000;
                    }
                    if name == "class.test" {
                        answer.questions[0].qclass = 3;
                    }
                    if name == "id.test" {
                        answer.id = 77;
                    }
                    answer
                        .answers
                        .push(Record::a(name, 60, Ipv4Addr::LOCALHOST));
                    let delay = match name {
                        "slow-headers.test" => 1150,
                        "long-headers.test" => 2200,
                        "slow-body.test" | "late.test" => 1650,
                        _ => 0,
                    };
                    if delay != 0 {
                        let early_headers = name == "slow-body.test";
                        tokio::spawn(async move {
                            if !early_headers {
                                tokio::time::sleep(Duration::from_millis(delay)).await;
                            }
                            if let Ok(mut stream) =
                                reply.send_response(http::Response::new(()), false)
                            {
                                if early_headers {
                                    tokio::time::sleep(Duration::from_millis(delay)).await;
                                }
                                let _ = stream.send_data(bytes::Bytes::from(answer.encode()), true);
                            }
                        });
                        continue;
                    }
                    if name == "sibling.test" {
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_millis(1150)).await;
                            if let Ok(mut stream) =
                                reply.send_response(http::Response::new(()), false)
                            {
                                let _ = stream.send_data(bytes::Bytes::from(answer.encode()), true);
                            }
                        });
                        continue;
                    }
                    if let Ok(mut stream) = reply.send_response(http::Response::new(()), false) {
                        let _ = stream.send_data(bytes::Bytes::from(answer.encode()), true);
                    }
                }
            });
        }
    });
    let mut cfg = serde_json::json!({"dns":{"timeout":timeout,"servers":[
        {"type":"https","tag":"one","server":"127.0.0.1","server_port":port,
            "tls":{"server_name":"localhost","certificate":[cert.cert.pem()]}},
        {"type":"https","tag":"two","server":"127.0.0.1","server_port":port,"domain_resolver":"boot",
            "tls":{"server_name":"localhost","certificate":[cert.cert.pem()]}},
        {"type":"hosts","tag":"boot","predefined":{"up.test":"127.0.0.1"}}],"final":"one"}});
    if group {
        // One member never replies. The other is reached through a
        // selector and encounters an idle half-open H2 session.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _socket = silent;
            std::future::pending::<()>().await;
        });
        cfg["dns"]["servers"][0]["detour"] = serde_json::json!("selected");
        cfg["dns"]["servers"].as_array_mut().unwrap().extend([
            serde_json::json!({"type":"udp","tag":"slow","server":"127.0.0.1","server_port":silent_port}),
            serde_json::json!({"type":"group","tag":"dns-proxy","servers":["slow","one"]}),
        ]);
        cfg["outbounds"] = serde_json::json!([{"type":"direct","tag":"out"},
            {"type":"selector","tag":"selected","outbounds":["out"]}]);
        cfg["dns"]["final"] = serde_json::json!("dns-proxy");
    }
    (
        Engine::new(option::parse(&cfg.to_string()).unwrap()),
        rx,
        connections,
    )
}

#[tokio::test]
async fn batch73_doh_bad_response_never_cached() {
    let (engine, mut rx) = batch73_h2_fixture().await;
    for name in ["echo.test", "class.test", "id.test"] {
        for id in 1..=2 {
            let result = engine
                .dns_exchange(&Message::query(id, name, TYPE_A), "in")
                .await;
            assert!(result.is_err(), "accepted {name} as a valid response");
            assert_eq!(rx.try_recv().unwrap().1.id, 0);
            assert!(rx.try_recv().is_err(), "malformed response replayed");
        }
    }
}

#[tokio::test]
async fn batch73_h2_timeout_next_query_uses_fresh_connection() {
    let (engine, mut rx) = batch73_h2_fixture().await;
    engine
        .dns_exchange(&Message::query(1, "warm.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(rx.try_recv().unwrap().0, 1);
    let err = doh_gate_query(&engine, "stall.test").await;
    assert!(err.contains("timeout"), "{err}");
    assert_eq!(rx.try_recv().unwrap().0, 1);
    assert_eq!(
        engine
            .dns_router()
            .dns_state
            .bounded_stats()
            .doh_h2_sessions,
        0
    );
    let next = engine
        .dns_exchange(&Message::query(3, "after.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(next.id, 3);
    assert_eq!(rx.try_recv().unwrap().0, 2);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn batch73_h2_pool_separates_resolver_policies() {
    let (engine, mut rx) = batch73_h2_fixture().await;
    for (id, tag, conn) in [(1, "one", 1), (2, "two", 2), (3, "one", 1)] {
        engine
            .exchange_via(
                &Message::query(id, &format!("pool{id}.test"), TYPE_A),
                tag,
                &dns::QueryCtx::basic("in"),
            )
            .await
            .unwrap();
        assert_eq!(rx.try_recv().unwrap().0, conn, "cross-policy pool reuse");
    }
}

#[tokio::test]
async fn batch73_doh_only_explicit_ecs_survives_client_sanitization() {
    let (engine, mut rx) = batch73_h2_fixture().await;
    for explicit in [false, true] {
        let mut query = Message::query(99, "ecs.test", TYPE_A);
        query.edns = Some(Edns {
            udp_size: 1232,
            options: vec![(8, vec![0, 1, 24, 0, 192, 0, 2]), (12, vec![0; 8])],
            ..Default::default()
        });
        let mut ctx = dns::QueryCtx::basic("in");
        if explicit {
            ctx.client_subnet = Some("198.51.100.0/24".to_owned());
        }
        let answer = engine.dns_exchange_ctx(&query, &ctx).await.unwrap();
        assert_eq!(answer.id, 99);
        let (conn, wire) = rx.try_recv().unwrap();
        assert_eq!((conn, wire.id), (1, 0));
        if explicit {
            assert_eq!(
                wire.edns.expect("lost configured ECS").options,
                vec![(8, vec![0, 1, 24, 0, 198, 51, 100])]
            );
        } else {
            assert!(wire.edns.is_none());
        }
    }
}

#[tokio::test]
async fn batch73_h2_blackhole_group_retries_within_original_query() {
    let (engine, mut seen) = batch73_h2_server(true).await;
    engine
        .dns_exchange(&Message::query(90, "prime.test", TYPE_A), "tun")
        .await
        .unwrap();
    assert_eq!(seen.try_recv().unwrap().0, 1);
    let first = Message::query(91, "blackhole.test", TYPE_A);
    let duplicate = Message::query(92, "blackhole.test", TYPE_A);
    let start = std::time::Instant::now();
    let (a, b) = tokio::join!(
        engine.dns_exchange(&first, "tun"),
        engine.dns_exchange(&duplicate, "tun")
    );
    for (r, id) in [(a, 91), (b, 92)] {
        let r = r.expect("pooled h2 blackhole consumed the group deadline");
        assert_eq!((r.id, r.answers.len(), r.rcode()), (id, 1, 0));
    }
    assert!(start.elapsed() < std::time::Duration::from_millis(1650));
    for conn in [1, 2] {
        let (actual, q) = seen.try_recv().unwrap();
        assert_eq!(actual, conn);
        assert_eq!(q.questions[0].name, "blackhole.test");
    }
    assert!(
        seen.try_recv().is_err(),
        "same-question follower replayed independently"
    );
    let next = engine
        .dns_exchange(&Message::query(93, "follow.test", TYPE_A), "tun")
        .await
        .unwrap();
    assert_eq!(next.id, 93);
    assert_eq!(seen.try_recv().unwrap().0, 2);
    assert!(seen.try_recv().is_err());
    let stats = engine.dns_router().dns_state.bounded_stats();
    assert_eq!(
        (
            stats.singleflight_inflight,
            stats.singleflight_followers,
            stats.doh_h2_in_flight
        ),
        (0, 0, 0)
    );
}

#[tokio::test]
async fn batch73_h2_blackhole_concurrent_timeout_rotation_is_single() {
    let (engine, mut seen) = batch73_h2_server(true).await;
    engine
        .dns_exchange(&Message::query(1, "prime.test", TYPE_A), "tun")
        .await
        .unwrap();
    assert_eq!(seen.try_recv().unwrap().0, 1);
    let mut tasks = Vec::new();
    for id in 2..=9 {
        let engine = engine.clone();
        tasks.push(tokio::spawn(async move {
            let q = Message::query(id, &format!("blackhole{id}.test"), TYPE_A);
            engine.dns_exchange(&q, "tun").await
        }));
    }
    for (i, t) in tasks.into_iter().enumerate() {
        let answer = t
            .await
            .unwrap()
            .expect("concurrent blackholed H2 stream failed to rotate");
        assert_eq!((answer.id, answer.answers.len()), (i as u16 + 2, 1));
    }
    let mut trace = std::collections::BTreeMap::new();
    while let Ok((conn, q)) = seen.try_recv() {
        trace
            .entry(q.questions[0].name.clone())
            .or_insert_with(Vec::new)
            .push(conn);
    }
    assert_eq!(trace.len(), 8);
    for seq in trace.values() {
        assert_eq!(seq, &[1, 2]);
    }
    assert_eq!(
        engine
            .dns_router()
            .dns_state
            .bounded_stats()
            .doh_h2_sessions,
        1
    );
}

#[tokio::test]
async fn batch73_h2_blackhole_eviction_keeps_active_sibling_alive() {
    let (engine, mut seen) = batch73_h2_server(true).await;
    // The cold stream owns the original session and keeps its full deadline.
    let sibling = Message::query(1, "sibling.test", TYPE_A);
    let mut active = Box::pin(engine.dns_exchange(&sibling, "tun"));
    tokio::select! {
        msg=seen.recv()=>assert_eq!(msg.unwrap().0,1),
        r=&mut active=>panic!("sibling ended early {r:?}"),
    };
    let q = Message::query(2, "blackhole.test", TYPE_A);
    let (sibling, recovered) = tokio::join!(active, engine.dns_exchange(&q, "tun"));
    assert_eq!(sibling.unwrap().id, 1);
    assert_eq!(recovered.expect("shared session blocked the retry").id, 2);
    for id in [1, 2] {
        let (actual, wire) = seen.try_recv().unwrap();
        assert_eq!(wire.questions[0].name, "blackhole.test");
        assert_eq!(actual, id);
    }
    assert!(seen.try_recv().is_err(), "unexpected duplicate stream");
}

async fn batch76_answer(engine: &Arc<Engine>, name: &str) {
    let reply = engine
        .dns_exchange(&Message::query(76, name, TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(
        (reply.id, reply.answers.len(), reply.rcode()),
        (76, 1, 0),
        "{name}"
    );
    assert_eq!(reply.questions[0].name, name);
}

#[tokio::test]
async fn batch76_h2_slow_headers_and_body_keep_original_stream() {
    let (engine, mut seen, count) = doh_test_server(false, "1800ms", 0).await;
    for name in [
        "prime.test",
        "slow-headers.test",
        "slow-body.test",
        "follow.test",
    ] {
        batch76_answer(&engine, name).await;
        let (id, q) = seen.try_recv().unwrap();
        assert_eq!((id, q.questions[0].name.as_str()), (1, name));
        assert!(seen.try_recv().is_err(), "replayed {name}");
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn batch76_h2_no_two_second_cap() {
    let (engine, mut seen, count) = doh_test_server(false, "5s", 0).await;
    for name in ["prime.test", "long-headers.test"] {
        batch76_answer(&engine, name).await;
        assert_eq!(seen.try_recv().unwrap().0, 1);
        assert!(seen.try_recv().is_err());
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn batch76_h2_late_original_survives_failed_rescue() {
    let (engine, mut seen, _) = doh_test_server(false, "1800ms", 0).await;
    batch76_answer(&engine, "prime.test").await;
    batch76_answer(&engine, "late.test").await;
    assert_eq!(seen.try_recv().unwrap().0, 1);
    assert_eq!(seen.try_recv().unwrap().0, 1);
    assert!(seen.len() <= 1, "more than one recovery attempt");
    assert_eq!(
        engine
            .dns_router()
            .dns_state
            .bounded_stats()
            .doh_h2_in_flight,
        0
    );
}

#[tokio::test]
async fn batch76_h2_stream_and_response_errors_never_poison_pool() {
    let (engine, mut seen, count) = doh_test_server(false, "3s", 0).await;
    batch76_answer(&engine, "prime.test").await;
    assert_eq!(seen.try_recv().unwrap().0, 1);
    for name in [
        "http-error.test",
        "stream-error.test",
        "bad-dns.test",
        "oversized.test",
        "class.test",
        "id.test",
        "echo.test",
    ] {
        let error = doh_gate_query(&engine, name).await;
        assert!(!error.contains("timeout"), "{name} {error}");
        if name == "http-error.test" {
            assert!(error.contains("503"));
        }
        if name == "oversized.test" {
            assert!(error.contains("too large"));
        }
        let (id, q) = seen.try_recv().unwrap();
        assert_eq!((id, q.questions[0].name.as_str()), (1, name));
        assert!(seen.try_recv().is_err(), "unexpected replay of {name}");
        let stats = engine.dns_router().dns_state.bounded_stats();
        assert_eq!((stats.doh_h2_sessions, stats.doh_h2_in_flight), (1, 0));
    }
    batch76_answer(&engine, "follow.test").await;
    assert_eq!(seen.try_recv().unwrap().0, 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn batch76_h2_reset_retry_does_not_displace_healthy_session() {
    let (engine, mut seen) = batch73_h2_fixture().await;
    for name in ["prime.test", "cancel.test", "follow.test"] {
        batch76_answer(&engine, name).await;
    }
    assert_eq!(
        std::iter::from_fn(|| seen.try_recv().ok())
            .map(|v| v.0)
            .collect::<Vec<_>>(),
        [1, 1, 2, 1]
    );
}

#[tokio::test]
async fn batch76_h2_goaway_rotates_once() {
    let (engine, mut seen) = batch73_h2_fixture().await;
    for name in ["prime.test", "lost.test", "follow.test"] {
        batch76_answer(&engine, name).await;
    }
    assert_eq!(
        std::iter::from_fn(|| seen.try_recv().ok())
            .map(|v| v.0)
            .collect::<Vec<_>>(),
        [1, 1, 2, 2]
    );
}

#[tokio::test]
async fn batch76_gate_slow_tls_burst_dials_once() {
    let (engine, mut seen, count) = doh_test_server(false, "4s", 1200).await;
    let mut burst = tokio::task::JoinSet::new();
    for i in 0..12 {
        let engine = engine.clone();
        burst.spawn(async move { batch76_answer(&engine, &format!("burst{i}.test")).await });
    }
    while let Some(result) = burst.join_next().await {
        result.unwrap();
    }
    assert_eq!(count.load(Ordering::SeqCst), 1, "overlapping TLS dials");
    assert_eq!(seen.len(), 12);
    while let Ok((id, _)) = seen.try_recv() {
        assert_eq!(id, 1);
    }
    assert_eq!(engine.dns_router().dns_state.bounded_stats().doh_gates, 1);
}

#[tokio::test]
async fn batch76_gate_handoff_closes_stalled_connect_before_next() {
    use std::time::Duration;
    let (engine, listener) = doh_gate_fixture().await;
    let mut owner = Box::pin(doh_gate_query(&engine, "stuck.test"));
    let mut first = tokio::select! {
        stream = doh_gate_connect(&listener) => stream,
        e = &mut owner => panic!("{e}"),
    };
    let mut follower = Box::pin(doh_gate_query(&engine, "queued.test"));
    let mut second = tokio::select! {
        stream = doh_gate_connect(&listener) => stream,
        e = &mut follower => panic!("{e}"),
    };
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(150), first.read_u8())
            .await
            .expect("first CONNECT was still live when the second began")
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    second
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        .await
        .unwrap();
    assert!(follower.await.contains("502"));
    assert!(owner.await.contains("timeout"));
}
