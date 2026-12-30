use singbox::{Engine, HostEnvironment};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

/// SOCKS5 CONNECT by domain; returns reply code.
async fn socks5_domain(proxy: SocketAddr, host: &str, port: u16) -> u8 {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    match stream.read_exact(&mut head).await {
        Ok(_) => head[1],
        Err(_) => 0xFF,
    }
}

#[tokio::test]
async fn inline_local_remote_rule_sets_route() {
    let echo = echo_server().await;
    // Local source-format rule-set file.
    let dir = std::env::temp_dir().join(format!("sbrs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let local_path = dir.join("local.json");
    std::fs::write(
        &local_path,
        r#"{"version":3,"rules":[{"domain_suffix":"local.test"}]}"#,
    )
    .unwrap();
    // Remote binary (SRS) rule-set served over HTTP with ETag.
    let srs_body = singbox::srs::write_srs(&[
        option::HeadlessRule::Default(Box::new(option::Conditions {
            domain_suffix: vec!["remote.test".into()],
            ..Default::default()
        })),
        option::HeadlessRule::Default(Box::new(option::Conditions {
            ip_cidr: vec!["203.0.113.0/24".into()],
            ..Default::default()
        })),
    ])
    .unwrap();
    let requests = Arc::new(Mutex::new(0usize));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    {
        let requests = requests.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let requests = requests.clone();
                let body = srs_body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    *requests.lock().unwrap() += 1;
                    if req.contains("If-None-Match: \"v1\"") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                });
            }
        });
    }
    let json = format!(
        r#"{{
          "dns": {{"servers": [{{"type":"hosts","tag":"hosts","predefined":{{
              "a.inline.test":["127.0.0.1"],"a.local.test":["127.0.0.1"],
              "a.remote.test":["127.0.0.1"],"other.test":["127.0.0.1"]}}}}],
            "final": "hosts"}},
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"block","tag":"block"}}
          ],
          "route": {{
            "rule_set": [
              {{"type":"inline","tag":"inline-set","rules":[{{"domain_suffix":"inline.test"}}]}},
              {{"type":"local","tag":"local-set","path":"{}"}},
              {{"type":"remote","tag":"remote-set","url":"http://{http_addr}/geo.srs","update_interval":"1h","download_detour":"direct"}}
            ],
            "rules": [
              {{"rule_set":["inline-set","local-set","remote-set"],"outbound":"direct"}}
            ],
            "final": "block"
          }}
        }}"#,
        local_path.display()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    assert!(engine.rule_set_loaded("remote-set"));
    assert_eq!(engine.rule_set_rule_count("remote-set"), 2);
    for host in ["a.inline.test", "a.local.test", "a.remote.test"] {
        assert_eq!(
            socks5_domain(proxy, host, echo.port()).await,
            0x00,
            "{host} should route direct"
        );
    }
    assert_ne!(
        socks5_domain(proxy, "other.test", echo.port()).await,
        0x00,
        "unmatched should hit block final"
    );
    // Refresh with ETag -> 304, rules kept.
    engine.refresh_rule_set("remote-set").await.unwrap();
    assert!(engine.rule_set_loaded("remote-set"));
    assert_eq!(*requests.lock().unwrap(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn srs_roundtrip_and_errors() {
    let rules = vec![
        option::HeadlessRule::Default(Box::new(option::Conditions {
            domain: vec!["exact.example.com".into()],
            domain_suffix: vec!["example.com".into(), ".cdn.example.net".into()],
            domain_keyword: vec!["tracker".into()],
            ip_cidr: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
            port: vec![443],
            port_range: vec!["8000:9000".into()],
            process_name: vec!["curl".into()],
            network_type: vec!["wifi".into()],
            network_is_expensive: true,
            query_type: vec![1, 28],
            invert: false,
            ..Default::default()
        })),
        option::HeadlessRule::Logical {
            mode: "and".into(),
            rules: vec![option::HeadlessRule::Default(Box::new(
                option::Conditions {
                    domain_suffix: vec!["logical.test".into()],
                    ..Default::default()
                },
            ))],
            invert: true,
        },
    ];
    let bytes = singbox::srs::write_srs(&rules).unwrap();
    assert_eq!(&bytes[..3], b"SRS");
    assert_eq!(bytes[3], 5);
    let parsed = singbox::srs::parse_srs(&bytes).unwrap();
    assert_eq!(parsed.len(), 2);
    let option::HeadlessRule::Default(c) = &parsed[0] else {
        panic!("expected default rule");
    };
    // Compact storage: no expanded string lists resident.
    assert!(c.domain.is_empty() && c.domain_suffix.is_empty(), "{c:?}");
    assert!(c.ip_cidr.is_empty(), "{c:?}");
    let set = c.domain_set.as_ref().expect("domain set");
    assert!(set.matches("exact.example.com"));
    assert!(set.matches("www.example.com"));
    assert!(set.matches("a.cdn.example.net"));
    assert!(!set.matches("cdn.example.net"));
    assert!(c.ip_ranges.contains("10.1.2.3".parse().unwrap()));
    assert!(c.ip_ranges.contains("2001:db8::1".parse().unwrap()));
    let (domains, suffixes) = c.domain_lists();
    assert!(domains.contains(&"exact.example.com".to_string()));
    assert!(suffixes.contains(&"example.com".to_string()));
    assert!(c.ip_cidr_list().contains(&"10.0.0.0/8".to_string()));
    assert!(c.ip_cidr_list().contains(&"2001:db8::/32".to_string()));
    assert_eq!(c.port, vec![443]);
    assert_eq!(c.process_name, vec!["curl".to_string()]);
    assert_eq!(c.network_type, vec!["wifi".to_string()]);
    assert!(c.network_is_expensive);
    assert_eq!(c.query_type, vec![1, 28]);
    let option::HeadlessRule::Logical { mode, invert, .. } = &parsed[1] else {
        panic!("expected logical rule");
    };
    assert_eq!(mode, "and");
    assert!(*invert);
    // Official error messages.
    assert!(singbox::srs::parse_srs(b"NOPE....")
        .unwrap_err()
        .to_string()
        .contains("invalid sing-box rule-set file"));
    let mut bad_version = bytes.clone();
    bad_version[3] = 99;
    assert!(singbox::srs::parse_srs(&bad_version)
        .unwrap_err()
        .to_string()
        .contains("unsupported version: 99"));
}

#[test]
fn srs_large_domain_set_roundtrip() {
    // cn-domain-scale set: succinct-set decoding must stay
    // near-linear (rank/select index), not quadratic in the
    // bitmap size — that made cached rule-sets take ~4.3s of
    // every device startup.
    let suffixes: Vec<String> = (0..60_000)
        .map(|i| format!("host{i}.example{}.com", i % 997))
        .collect();
    let rules = vec![option::HeadlessRule::Default(Box::new(
        option::Conditions {
            domain_suffix: suffixes,
            ..Default::default()
        },
    ))];
    let bytes = singbox::srs::write_srs(&rules).unwrap();
    let started = std::time::Instant::now();
    let parsed = singbox::srs::parse_srs(&bytes).unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "large srs parse too slow: {:?}",
        started.elapsed()
    );
    let option::HeadlessRule::Default(c) = &parsed[0] else {
        panic!("expected default rule");
    };
    assert!(c.domain_suffix.is_empty());
    let set = c.domain_set.as_ref().expect("domain set");
    assert!(set.matches("host59999.example179.com"));
    assert!(set.matches("www.host59999.example179.com"));
    assert!(
        set.memory_bytes() < 1_000_000,
        "compact set too large: {}",
        set.memory_bytes()
    );
}

#[test]
fn srs_adguard_set_roundtrip_compact() {
    // AdGuard rules stay a succinct set end to end:
    // write encodes lines to keys, read keeps the set
    // (no resident rule strings), match walks the trie
    // with official || / | / ^ / * semantics, and a
    // rewrite of the parsed rules is byte-stable.
    let rules = vec![option::HeadlessRule::Default(Box::new(
        option::Conditions {
            adguard_domain: vec![
                "||ads.example.com^".into(),
                "|exact.example.net^".into(),
                "tracker.example.org".into(),
                "||ex*le.example.dev^".into(),
            ],
            ip_cidr: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
            ..Default::default()
        },
    ))];
    let bytes = singbox::srs::write_srs(&rules).unwrap();
    let parsed = singbox::srs::parse_srs(&bytes).unwrap();
    let option::HeadlessRule::Default(c) = &parsed[0] else {
        panic!("expected default rule");
    };
    assert!(c.adguard_domain.is_empty(), "{c:?}");
    let set = c.adguard_set.as_ref().expect("adguard set");
    assert!(set.matches("www.ads.example.com"));
    assert!(!set.matches("notads.example.com"));
    assert!(set.matches("exact.example.net"));
    assert!(!set.matches("www.exact.example.net"));
    assert!(set.matches("istracker.example.org.cn"));
    assert!(set.matches("example.example.dev"));
    assert!(!set.matches("example.example.dev.cn"));
    let mut lines = c.adguard_lines();
    lines.sort();
    assert_eq!(
        lines,
        [
            "tracker.example.org",
            "|exact.example.net^",
            "||ads.example.com^",
            "||ex*le.example.dev^",
        ]
    );
    // IP ranges: 8-byte v4 + 32-byte v6 resident form
    // plus the two Arc allocation headers (batch 3
    // estimate calibration).
    assert_eq!(c.ip_ranges.memory_bytes(), 8 + 32 + 32);
    assert_eq!(singbox::srs::write_srs(&parsed).unwrap(), bytes);
}

#[tokio::test]
async fn route_conditions_host_environment_and_logical() {
    let echo = echo_server().await;
    let json = r#"{
      "dns": {"servers": [{"type":"hosts","tag":"hosts","predefined":{"app.example.com":["127.0.0.1"]}}],
        "final": "hosts"},
      "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
      "outbounds": [
        {"type":"direct","tag":"direct"},
        {"type":"block","tag":"block"}
      ],
      "route": {"rules": [
        {"type":"logical","mode":"and","rules":[
           {"domain_regex":"^app\\..*\\.com$"},
           {"clash_mode":"Rule","network_type":"wifi","wifi_ssid":"HomeNet","process_name":"curl"}
        ],"outbound":"direct"}
      ], "final": "block"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    // No host environment: platform conditions do not match.
    assert_ne!(
        socks5_domain(proxy, "app.example.com", echo.port()).await,
        0x00
    );
    engine.set_host_environment(HostEnvironment {
        clash_mode: Some("Rule".into()),
        network_type: Some("wifi".into()),
        wifi_ssid: Some("HomeNet".into()),
        process_name: Some("curl".into()),
        ..Default::default()
    });
    assert_eq!(
        socks5_domain(proxy, "app.example.com", echo.port()).await,
        0x00
    );
    // Wrong wifi: no match again.
    engine.set_host_environment(HostEnvironment {
        clash_mode: Some("Rule".into()),
        network_type: Some("wifi".into()),
        wifi_ssid: Some("Cafe".into()),
        process_name: Some("curl".into()),
        ..Default::default()
    });
    assert_ne!(
        socks5_domain(proxy, "app.example.com", echo.port()).await,
        0x00
    );
}

/// FlClash-shell stage-0 gate: SUBNET TYPE:WIFI/CELLULAR
/// equivalent — route + DNS `network_type` conditions must
/// follow the host-pushed network type at runtime.
#[tokio::test]
async fn network_type_route_and_dns_split_wifi_cellular() {
    let echo = echo_server().await;
    let json = r#"{
      "dns": {"servers": [
          {"type":"hosts","tag":"wifi-dns","predefined":{"app.example.com":["127.0.0.1"]}},
          {"type":"hosts","tag":"cell-dns","predefined":{"app.example.com":["127.0.0.2"]}}],
        "rules": [
          {"network_type":"wifi","server":"wifi-dns"},
          {"network_type":"cellular","server":"cell-dns"}],
        "final": "cell-dns", "disable_cache": true},
      "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
      "outbounds": [
        {"type":"direct","tag":"direct"},
        {"type":"block","tag":"block"}
      ],
      "route": {"rules": [
        {"network_type":"wifi","outbound":"direct"},
        {"network_type":"cellular","outbound":"block"}
      ], "final": "block", "default_domain_resolver": "wifi-dns"}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    // No host network type pushed: neither rule matches,
    // final block applies (official: unknown network type
    // never satisfies a network_type condition).
    assert_ne!(
        socks5_domain(proxy, "app.example.com", echo.port()).await,
        0x00
    );
    // Wi-Fi: route rule sends direct, connection succeeds.
    engine.set_host_environment(HostEnvironment {
        network_type: Some("wifi".into()),
        ..Default::default()
    });
    assert_eq!(
        socks5_domain(proxy, "app.example.com", echo.port()).await,
        0x00
    );
    // DNS rule follows the same pushed type.
    let ips = engine
        .resolve_domain("app.example.com", None, None, "in", false)
        .await
        .unwrap();
    assert_eq!(ips, vec!["127.0.0.1".parse::<std::net::IpAddr>().unwrap()]);
    // Cellular: same config now blocks — the split follows
    // the pushed type, no restart.
    engine.set_host_environment(HostEnvironment {
        network_type: Some("cellular".into()),
        ..Default::default()
    });
    assert_ne!(
        socks5_domain(proxy, "app.example.com", echo.port()).await,
        0x00
    );
    let ips = engine
        .resolve_domain("app.example.com", None, None, "in", false)
        .await
        .unwrap();
    assert_eq!(ips, vec!["127.0.0.2".parse::<std::net::IpAddr>().unwrap()]);
    // Back to Wi-Fi restores direct.
    engine.set_host_environment(HostEnvironment {
        network_type: Some("wifi".into()),
        ..Default::default()
    });
    assert_eq!(
        socks5_domain(proxy, "app.example.com", echo.port()).await,
        0x00
    );
}

#[tokio::test]
async fn dns_rule_set_predefined() {
    let json = r#"{
      "dns": {
        "servers": [{"type":"hosts","tag":"hosts","predefined":{"x.test":["127.0.0.1"]}}],
        "rules": [
          {"rule_set":"ads","action":"predefined","answer":["ads.test. 60 IN A 0.0.0.0"]}
        ],
        "final": "hosts"
      },
      "outbounds": [{"type":"direct","tag":"direct"}],
      "route": {"rule_set": [
        {"type":"inline","tag":"ads","rules":[{"domain_suffix":"ads.test"}]}
      ]}
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    engine.start_rule_sets().await.unwrap();
    let ips = engine
        .resolve_domain("x.ads.test", None, None, "in", false)
        .await
        .unwrap();
    assert!(
        !ips.is_empty()
            && ips
                .iter()
                .all(|ip| *ip == std::net::IpAddr::from([0, 0, 0, 0]))
    );
}

#[test]
fn rule_set_config_errors_listed() {
    // Unknown rule-set reference.
    let err = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"d"}],
            "route":{"rules":[{"rule_set":"nope","outbound":"d"}]}}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("unknown rule-set: nope"), "{err}");
    // Missing format (no .json/.srs extension).
    let err = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"d"}],
            "route":{"rule_set":[{"type":"remote","tag":"r","url":"https://example.com/list"}]}}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("missing format"), "{err}");
    // SBR path + initial_path conflict.
    let err = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"d"}],
            "route":{"rule_set":[{"type":"remote","tag":"r","url":"https://example.com/a.srs",
              "path":"/tmp/a.srs","initial_path":"/tmp/b.srs"}]}}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("mutually exclusive"), "{err}");
    // Unmatchable condition errors explicitly, not silently.
    let err = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"d"}],
            "route":{"rules":[{"match_response":true,"outbound":"d"}]}}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("unknown/unimplemented fields: match_response"),
        "{err}"
    );
}

/// Route resolve action route_only (reF1nd semantics):
/// resolve fills CacheIPs so the following ip_cidr rule
/// matches, but the resolved address (127.0.0.2, nothing
/// listening) is NOT the dial destination — direct drops
/// it and re-resolves via its own domain_resolver
/// (127.0.0.1). Official route_only would dial 127.0.0.2.
#[tokio::test]
async fn route_resolve_route_only_enables_ip_rule_direct_reresolves() {
    let echo = echo_server().await;
    let json = r#"{
          "dns": {
            "servers": [
              {"type":"hosts","tag":"resolve-hosts","predefined":{"echo.test":["127.0.0.2"]}},
              {"type":"hosts","tag":"direct-hosts","predefined":{"echo.test":["127.0.0.1"]}}
            ],
            "final": "resolve-hosts",
            "strategy": "ipv4_only"
          },
          "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
          "outbounds": [
            {"type":"direct","tag":"direct","domain_resolver":"direct-hosts"},
            {"type":"block","tag":"block"}
          ],
          "route": {
            "rules": [
              {"action":"resolve","route_only":true,"strategy":"ipv4_only"},
              {"ip_cidr":"127.0.0.0/8","outbound":"direct"}
            ],
            "final": "block",
            "default_domain_resolver": "resolve-hosts"
          }
        }"#
    .to_string();
    let options = option::parse(&json).unwrap();
    let engine = Engine::new(options);
    let addrs = engine.start_inbounds().await.unwrap();
    let proxy = *addrs.values().next().unwrap();
    assert_eq!(socks5_domain(proxy, "echo.test", echo.port()).await, 0x00);
    assert_ne!(socks5_domain(proxy, "other.test", echo.port()).await, 0x00);
}

/// Cached remote rule-set: startup must not synchronously
/// revalidate through a dead URL (cached-but-stuck report).
#[tokio::test]
async fn cached_remote_rule_set_startup_does_not_block() {
    let dir = std::env::temp_dir().join(format!("sbrs-cached-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cache_path = dir.join("cached.json");
    std::fs::write(
        &cache_path,
        r#"{"version":3,"rules":[{"domain_suffix":"cached.test"}]}"#,
    )
    .unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);
    let json = format!(
        r#"{{
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "route": {{
            "rule_set": [
              {{"type":"remote","tag":"cached-set","format":"source",
                "url":"http://{closed_addr}/list.json",
                "path":"{}","update_interval":"10d"}}
            ],
            "rules": [{{"rule_set":"cached-set","outbound":"direct"}}],
            "final": "direct"
          }}
        }}"#,
        cache_path.display()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let started = std::time::Instant::now();
    engine.start_inbounds().await.unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "startup blocked on cached rule-set revalidation: {:?}",
        started.elapsed()
    );
    assert!(engine.rule_set_loaded("cached-set"));
    assert_eq!(engine.rule_set_rule_count("cached-set"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn remote_rule_set_initial_fetch_failure_fails_startup() {
    // A4 (user-decided fail-closed, official
    // rule_set_remote.go Start): a remote rule-set with no
    // cache/initial_path seed whose initial fetch fails
    // fails startup instead of starting with empty rules
    // (which would silently route unmatched traffic).
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let json = format!(
        r#"{{
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"selector","tag":"Proxy","outbounds":["direct"],"default":"direct"}}
          ],
          "route": {{
            "rule_set": [
              {{"type":"remote","tag":"ads","format":"binary",
                "url":"http://127.0.0.1:{dead_port}/ads.srs",
                "download_detour":"Proxy","update_interval":"24h"}}
            ],
            "rules": [{{"rule_set":["ads"],"outbound":"direct"}}],
            "final": "Proxy"
          }}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let err = engine.start_inbounds().await.unwrap_err().to_string();
    assert!(err.contains("ads"), "error must name the set: {err}");
    assert!(!engine.rule_set_loaded("ads"));
}

/// A hung rule-set endpoint must not wedge refresh forever:
/// the bounded refresh times out, the fetch gate releases,
/// and the next manual update succeeds. (Official
/// rule_set_remote.go ends the fetch via request-context
/// cancellation on Close; this kernel bounds it instead.)
#[tokio::test]
async fn remote_rule_set_hung_fetch_times_out_and_releases_gate() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let hang = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    {
        let hang = hang.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let hang = hang.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    if hang.load(Ordering::SeqCst) {
                        // Never respond; hold the socket open.
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                        return;
                    }
                    let body = r#"{"version":3,"rules":[{"domain_suffix":"remote.test"}]}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                });
            }
        });
    }
    let json = format!(
        r#"{{
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "route": {{
            "rule_set": [
              {{"type":"remote","tag":"remote-set","format":"source","url":"http://{http_addr}/geo.json","update_interval":"1h","download_detour":"direct"}}
            ],
            "final": "direct"
          }}
        }}"#
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_rule_sets().await.unwrap();
    assert!(engine.rule_set_loaded("remote-set"));

    std::env::set_var("SING_BOX_RULE_SET_UPDATE_TIMEOUT_MS", "300");
    hang.store(true, Ordering::SeqCst);
    let err = engine.refresh_rule_set("remote-set").await.unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(engine.rule_set_loaded("remote-set"));
    // Gate released: next update goes through.
    hang.store(false, Ordering::SeqCst);
    engine.refresh_rule_set("remote-set").await.unwrap();
    std::env::remove_var("SING_BOX_RULE_SET_UPDATE_TIMEOUT_MS");
}

/// A7: remote rule-set update scheduling aligns to
/// lastUpdated (route/rule/rule_set_updater.go loopUpdate:
/// next = lastUpdated + updateInterval), not to process
/// start. A cache fetched 1.2s ago with a 2s interval is
/// due 0.8s after restart, not a full interval later.
#[tokio::test]
async fn remote_rule_set_update_aligns_to_last_updated() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    {
        let hits = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = hits.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    let body = r#"{"version":3,"rules":[{"domain_suffix":"remote.test"}]}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                });
            }
        });
    }
    let dir = std::env::temp_dir().join(format!("sbrs-a7-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cache_path = dir.join("cache.db");
    let json = format!(
        r#"{{
          "experimental": {{"cache_file": {{"enabled": true, "path": "{}"}}}},
          "outbounds": [{{"type":"direct","tag":"direct"}}],
          "route": {{
            "rule_set": [
              {{"type":"remote","tag":"remote-set","format":"source",
                "url":"http://{http_addr}/geo.json","update_interval":"2s",
                "download_detour":"direct"}}
            ],
            "final": "direct"
          }}
        }}"#,
        cache_path.display()
    );
    // First start fetches and stamps lastUpdated in cache_file.
    let engine = Engine::new(option::parse(&json).unwrap());
    engine.start_inbounds().await.unwrap();
    assert!(engine.rule_set_loaded("remote-set"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    engine.close_tasks();
    let _ = engine.wait_tasks(std::time::Duration::from_secs(2)).await;
    drop(engine);

    // Restart 1.2s after the fetch: due in ~0.8s.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let engine = Engine::new(option::parse(&json).unwrap());
    let restarted = std::time::Instant::now();
    engine.start_inbounds().await.unwrap();
    assert!(engine.rule_set_loaded("remote-set"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
    while hits.load(Ordering::SeqCst) < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "update not aligned to lastUpdated: hits={} after {:?}",
            hits.load(Ordering::SeqCst),
            restarted.elapsed()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    engine.close_tasks();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A8: route/rule/rule_item_domain.go NewDomainItem rejects
/// empty domain/domain_suffix items, and the domain items
/// (domain/domain_suffix/domain_keyword/domain_regex/
/// adguard) never match an empty host.
#[tokio::test]
async fn domain_empty_item_rejected_and_empty_host_never_matches() {
    for (field, message) in [
        ("domain", "domain: empty item is not allowed"),
        ("domain_suffix", "domain_suffix: empty item is not allowed"),
    ] {
        let json = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
                "route":{{"rules":[{{"{field}":[""],"outbound":"direct"}}],
                          "final":"direct"}}}}"#
        );
        let err = option::parse(&json).unwrap_err().to_string();
        assert!(err.contains(message), "{field}: {err}");
        // DNS rules and headless rule-set rules share the item.
        let json = format!(
            r#"{{"dns":{{"servers":[{{"type":"local","tag":"local"}}],
                         "rules":[{{"{field}":[""],"server":"local"}}]}},
                "outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
        );
        let err = option::parse(&json).unwrap_err().to_string();
        assert!(err.contains(message), "dns {field}: {err}");
    }
    // Empty host (IP destination, no sniffed domain):
    // domain_keyword [""] and domain_regex ["^$"] must not
    // match, so the final outbound applies.
    let echo = echo_server().await;
    let json = r#"{
      "outbounds": [
        {"type":"direct","tag":"direct"},
        {"type":"block","tag":"block"}
      ],
      "route": {
        "rules": [
          {"domain_keyword":[""],"outbound":"block"},
          {"domain_regex":["^$"],"outbound":"block"}
        ],
        "final": "direct"
      }
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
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
}

/// Inbound TCP has its own route walk. Check what reaches DNS over the wire,
/// including a zero TTL (distinct from an absent override) and a cache hit.
#[tokio::test]
async fn tcp_inbound_resolve_forwards_query_options() {
    use singbox::dns::{client_subnet_from_message, Message, Record, TYPE_A};
    use std::net::Ipv4Addr;

    let dns = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns_port = dns.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let observed = seen.clone();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = dns.accept().await.unwrap();
            let observed = observed.clone();
            tokio::spawn(async move {
                while let Ok(len) = stream.read_u16().await {
                    let mut bytes = vec![0; usize::from(len)];
                    stream.read_exact(&mut bytes).await.unwrap();
                    let query = Message::decode(&bytes).unwrap();
                    let question = &query.questions[0];
                    assert_eq!(question.qtype, TYPE_A);
                    observed
                        .lock()
                        .unwrap()
                        .push((question.name.clone(), client_subnet_from_message(&query)));
                    let mut response = query.response_to(0);
                    response
                        .answers
                        .push(Record::a(&question.name, 60, Ipv4Addr::LOCALHOST));
                    let bytes = response.encode();
                    stream.write_u16(bytes.len() as u16).await.unwrap();
                    stream.write_all(&bytes).await.unwrap();
                }
            });
        }
    });

    let config = serde_json::json!({
        "dns":{"servers":[{"type":"tcp","tag":"lab","server":"127.0.0.1","server_port":dns_port}]},
        "inbounds":[{"type":"socks","tag":"entry","listen":"127.0.0.1","listen_port":0}],
        "outbounds":[{"type":"direct","tag":"local"},{"type":"block","tag":"miss"}],
        "route":{"final":"miss","default_domain_resolver":"lab","rules":[
            {"domain":"cached.test","action":"resolve","server":"lab","strategy":"ipv4_only"},
            {"domain":"fresh.test","action":"resolve","server":"lab","strategy":"ipv4_only",
             "disable_cache":true,"client_subnet":"192.0.2.0/24"},
            {"domain":"zero.test","action":"resolve","server":"lab","strategy":"ipv4_only",
             "rewrite_ttl":0},
            {"ip_cidr":"127.0.0.1","outbound":"local"}
        ]}
    });
    let engine = Engine::new(option::parse(&config.to_string()).unwrap());
    let proxy = engine.start_inbounds().await.unwrap()["entry"];
    let echo = echo_server().await;
    let mut expected = Vec::new();
    for (host, queries, subnet) in [
        ("cached.test", 1, None),
        ("fresh.test", 2, Some("192.0.2.0/24")),
        ("zero.test", 2, None),
    ] {
        for _ in 0..2 {
            let code = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                socks5_domain(proxy, host, echo.port()),
            )
            .await
            .unwrap();
            assert_eq!(code, 0, "{host}");
        }
        for _ in 0..queries {
            expected.push((host.to_owned(), subnet.map(str::to_owned)));
        }
        assert_eq!(*seen.lock().unwrap(), expected, "{host}");
    }
    engine.close_tasks();
    server.abort();
}
