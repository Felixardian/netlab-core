//! Synthetic regression coverage for the beta.6 DNS wire and bootstrap paths.
use dns::{ecs_option, Edns, Message, TYPE_A, TYPE_AAAA};
use engine::Engine;

#[test]
fn reject_implicit_and_cyclic_bootstrap_before_dial() {
    for (servers, reason) in [
        (
            r#"{"type":"tcp","tag":"x","server":"server.test"}"#,
            "missing domain resolver",
        ),
        (
            r#"{"type":"udp","tag":"x","server":"server.test","domain_strategy":"ipv4_only"}"#,
            "missing domain resolver",
        ),
        (
            r#"{"type":"tcp","tag":"x","server":"server.test","domain_resolver":"x"}"#,
            "circular server dependency",
        ),
        (
            r#"{"type":"tcp","tag":"x","server":"a.test","domain_resolver":"y"},
            {"type":"udp","tag":"y","server":"b.test","domain_resolver":"x"}"#,
            "circular server dependency",
        ),
    ] {
        let config = format!(
            r#"{{"dns":{{"servers":[{{"type":"udp","tag":"up","server":"127.0.0.1"}},{servers}]}},
            "route":{{"default_domain_resolver":"up"}}}}"#
        );
        let engine = Engine::new(option::parse(&config).unwrap());
        let error = engine.validate_dns_startup().unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn numeric_dns_group_with_explicit_final_does_not_need_default_resolver() {
    // D08: numeric DNS server addresses already have a bootstrap
    // destination. A direct outbound resolves app destinations via
    // the DNS final and must not be rejected merely because there
    // are two DNS servers.
    let config = r#"{
        "dns":{"servers":[
            {"type":"udp","tag":"one","server":"127.0.0.1"},
            {"type":"udp","tag":"two","server":"127.0.0.2"}],
            "final":"two"},
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"final":"direct"}
    }"#;
    Engine::new(option::parse(config).unwrap())
        .validate_dns_startup()
        .unwrap();
}

#[test]
fn domain_proxy_with_multiple_dns_servers_still_requires_resolver() {
    // D08: removing the blanket direct-outbound gate must not
    // accept a proxy whose own domain endpoint has no resolver.
    let config = r#"{
        "dns":{"servers":[
            {"type":"udp","tag":"one","server":"127.0.0.1"},
            {"type":"udp","tag":"two","server":"127.0.0.2"}],
            "final":"two"},
        "outbounds":[{"type":"socks","tag":"proxy",
            "server":"proxy.test","server_port":1080}],
        "route":{"final":"proxy"}
    }"#;
    let error = Engine::new(option::parse(config).unwrap())
        .validate_dns_startup()
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("missing route.default_domain_resolver"),
        "{error}"
    );
}

#[test]
fn detour_may_own_a_domain_and_explicit_chains_are_valid() {
    let config = r#"{
        "dns":{"servers":[
            {"type":"udp","tag":"up","server":"127.0.0.1"},
            {"type":"tcp","tag":"hop","server":"hop.test","detour":"via"},
            {"type":"tcp","tag":"x","server":"a.test","domain_resolver":"y"},
            {"type":"udp","tag":"y","server":"b.test","domain_resolver":"up"}]},
        "route":{"default_domain_resolver":"up"},
        "outbounds":[{"type":"socks","tag":"via","server":"127.0.0.1","server_port":1080}]
    }"#;
    Engine::new(option::parse(config).unwrap())
        .validate_dns_startup()
        .unwrap();
}

#[tokio::test]
async fn original_query_subnet_and_do_are_conjunctive() {
    let config = r#"{"dns":{"client_subnet":"192.0.2.0/24","rules":[
        {"query_dnssec":true,"query_client_subnet":["192.0.2.0/24","2001:db8::/48"],
         "action":"predefined","answer":"*. 60 IN A 192.0.2.8"},
        {"action":"reject","no_drop":true}
    ]}}"#;
    let engine = Engine::new(option::parse(config).unwrap());
    for (subnet, flags, expected) in [
        (Some("192.0.2.128/25"), 0x8000, 0x8580),
        (Some("192.0.2.0/23"), 0x8000, 0x8005),
        (Some("2001:db8:0:1::/64"), 0x8000, 0x8580),
        (Some("192.0.2.0/24"), 0, 0x8005),
        (None, 0x8000, 0x8005),
    ] {
        let mut q = Message::query(13, "probe.test", TYPE_A);
        q.edns = Some(Edns {
            udp_size: 1232,
            flags,
            options: subnet
                .map(|s| (8, ecs_option(s).unwrap()))
                .into_iter()
                .collect(),
            ..Default::default()
        });
        let reply = engine.dns_exchange(&q, "test").await.unwrap();
        assert_eq!((reply.id, reply.flags), (13, expected));
        assert!(reply.edns.is_none());
    }
}

#[tokio::test]
async fn format_errors_and_discovery_precede_fakeip() {
    let config = r#"{"dns":{"servers":[
        {"type":"udp","tag":"up","server":"127.0.0.1"},
        {"type":"fakeip","tag":"pool","inet4_range":"198.18.0.0/30"}],
        "rules":[{"server":"pool"}]},"route":{"default_domain_resolver":"up"}}"#;
    let engine = Engine::new(option::parse(config).unwrap());
    for count in [0, 2] {
        let mut q = Message::query(23, "question.test", TYPE_A);
        q.questions = vec![q.questions[0].clone(); count];
        let r = engine.dns_exchange(&q, "test").await.unwrap();
        assert_eq!((r.id, r.flags, r.questions.len()), (23, 0x8001, count));
        assert!(r.answers.is_empty());
    }
    let mut q = Message::query(24, "_DnS.discovery.test", 64);
    q.flags = 0;
    assert_eq!(engine.dns_exchange(&q, "test").await.unwrap().flags, 0x8080);
    for kind in [TYPE_A, TYPE_AAAA, 64, 65] {
        let q = Message::query(25, "pool.test", kind);
        let reply = engine.dns_exchange(&q, "test").await.unwrap();
        assert_eq!(reply.flags, 0x8580);
        if kind == TYPE_A {
            assert_eq!(reply.answers[0].ttl, 600);
            assert_eq!(reply.answers[0].ip().unwrap().to_string(), "198.18.0.2");
        } else {
            assert!(reply.answers.is_empty());
        }
    }
}
