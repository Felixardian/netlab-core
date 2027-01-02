//! Route domain integration tests (Phase 3e): formerly
//! unit tests inside engine route.rs/ruleset.rs/
//! reference.rs; they drive a full engine, so they live
//! here with a dev-only engine dependency (same split
//! as crates/dns/tests and crates/group/tests).

use adapter::{PacketConn, RouteDecision, RoutePlan};
use common::{msg, BoxStream, CoreError};
use engine::Engine;
use option::RejectMethod;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[test]
fn route_async_sniff_rule_udp_no_panic() {
    // UDP associate with a leading sniff rule used to return a
    // non-terminal plan and panic on expect("terminal plan").
    let engine = Arc::new(Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rules":[{"action":"sniff"}],"final":"direct"}}"#,
        )
        .unwrap(),
    ));
    let mut target = common::Target {
        host: "8.8.8.8".into(),
        port: 53,
        network: "udp".into(),
        inbound: "mixed_in".into(),
        meta: Default::default(),
    };
    let plan = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(engine.route_async(&mut target))
        .unwrap();
    assert!(matches!(
        plan.decision,
        Some(adapter::RouteDecision::Outbound(ref tag)) if tag == "direct"
    ));
}

#[test]
fn reject_flood_overwrites_to_drop_after_50() {
    let engine =
        Engine::new(option::parse(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap());
    for _ in 0..50 {
        assert_eq!(
            engine.route_manager().reject_effective_method(
                "route",
                0,
                RejectMethod::Default,
                false
            ),
            RejectMethod::Default
        );
    }
    assert_eq!(
        engine
            .route_manager()
            .reject_effective_method("route", 0, RejectMethod::Default, false),
        RejectMethod::Drop
    );
    assert_eq!(
        engine
            .route_manager()
            .reject_effective_method("route", 0, RejectMethod::Reply, false),
        RejectMethod::Drop
    );
    // Other rules and the DNS side count separately; no_drop
    // and explicit drop are never overwritten.
    assert_eq!(
        engine
            .route_manager()
            .reject_effective_method("route", 1, RejectMethod::Default, false),
        RejectMethod::Default
    );
    assert_eq!(
        engine
            .route_manager()
            .reject_effective_method("dns", 0, RejectMethod::Default, false),
        RejectMethod::Default
    );
    for _ in 0..60 {
        assert_eq!(
            engine
                .route_manager()
                .reject_effective_method("route", 2, RejectMethod::Default, true),
            RejectMethod::Default
        );
    }
    assert_eq!(
        engine
            .route_manager()
            .reject_effective_method("route", 0, RejectMethod::Drop, false),
        RejectMethod::Drop
    );
    // Sustained flood: the window stays capped at 51
    // recorded triggers; every further trigger drops
    // unrecorded and is counted.
    let before = engine.route_manager().reject_flood_dropped();
    for _ in 0..1000 {
        assert_eq!(
            engine.route_manager().reject_effective_method(
                "route",
                0,
                RejectMethod::Default,
                false
            ),
            RejectMethod::Drop
        );
    }
    assert_eq!(engine.route_manager().reject_flood_dropped(), before + 1000);
}
fn target(host: &str) -> common::Target {
    common::Target {
        host: host.into(),
        port: 443,
        network: "tcp".into(),
        inbound: "mixed_in".into(),
        meta: Default::default(),
    }
}

fn decision_tag(engine: &Engine, target: &common::Target) -> String {
    match engine
        .route_manager()
        .route_plan(target, 0, false)
        .unwrap()
        .decision
    {
        Some(adapter::RouteDecision::Outbound(tag)) => tag,
        other => panic!("expected outbound decision, got {other:?}"),
    }
}

#[test]
fn bypass_and_sniff_override_destination() {
    // Bypass without outbound continues matching (matchRule);
    // with outbound it is terminal. Sniff-override replaces
    // the IP destination for later rules and the dial.
    let engine = Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},
                             {"type":"block","tag":"block"}],
                "route":{"rules":[
                  {"domain_suffix":"example.com","action":"bypass"},
                  {"domain_suffix":"example.com","action":"route","outbound":"block"},
                  {"action":"bypass","outbound":"direct"}],
                  "final":"block"}}"#,
        )
        .unwrap(),
    );
    let plan = engine
        .route_manager()
        .route_plan(&target("www.example.com"), 0, false)
        .unwrap();
    assert!(plan.bypass);
    assert_eq!(decision_tag(&engine, &target("www.example.com")), "block");
    assert_eq!(decision_tag(&engine, &target("other.test")), "direct");

    let engine = Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},
                             {"type":"block","tag":"block"}],
                "route":{"rules":[
                  {"action":"sniff-override-destination"},
                  {"domain_suffix":"example.com","action":"route","outbound":"block"}],
                  "final":"direct"}}"#,
        )
        .unwrap(),
    );
    let mut sniffed = target("203.0.113.7");
    sniffed.meta.sniffed_domain = Some("www.example.com".into());
    let plan = engine
        .route_manager()
        .route_plan(&sniffed, 0, false)
        .unwrap();
    assert_eq!(plan.override_address.as_deref(), Some("www.example.com"));
    assert_eq!(decision_tag(&engine, &sniffed), "block");
    // No sniffed domain: destination unchanged, final applies.
    assert_eq!(decision_tag(&engine, &target("203.0.113.7")), "direct");
}

#[test]
fn route_options_fields_carried() {
    let engine = Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"auto_detect_interface":true,"rules":[
                  {"action":"route-options","network_strategy":"fallback",
                   "fallback_delay":"250ms","udp_connect":true,
                   "udp_timeout":"30s","tls_fragment":true,
                   "tls_fragment_fallback_delay":"100ms"},
                  {"action":"route","outbound":"direct",
                   "udp_disable_domain_unmapping":true}],
                  "final":"direct"}}"#,
        )
        .unwrap(),
    );
    let plan = engine
        .route_manager()
        .route_plan(&target("example.com"), 0, false)
        .unwrap();
    assert_eq!(plan.options.network_strategy.as_deref(), Some("fallback"));
    assert_eq!(
        plan.options.fallback_delay,
        Some(std::time::Duration::from_millis(250))
    );
    assert!(plan.options.udp_connect);
    assert_eq!(
        plan.options.udp_timeout,
        Some(std::time::Duration::from_secs(30))
    );
    assert!(plan.options.tls_fragment);
    assert!(plan.options.udp_disable_domain_unmapping);
    let mut applied = target("example.com");
    plan.apply_override(&mut applied);
    assert_eq!(
        applied.meta.route_network_strategy.as_deref(),
        Some("fallback")
    );
    assert!(applied.meta.tls_fragment);
    // tls_spoof is carried to the dial/TLS layers
    // (transport tls_spoof.rs); spoof_method alone and
    // fragment+record_fragment conflict match upstream.
    let engine = Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
                "route":{"rules":[
                  {"action":"route-options","tls_spoof":"decoy.example",
                   "tls_spoof_method":"wrong-ack"}],
                  "final":"direct"}}"#,
        )
        .unwrap(),
    );
    let plan = engine
        .route_manager()
        .route_plan(&target("example.com"), 0, false)
        .unwrap();
    assert_eq!(plan.options.tls_spoof.as_deref(), Some("decoy.example"));
    assert_eq!(plan.options.tls_spoof_method.as_deref(), Some("wrong-ack"));
    let mut applied = target("example.com");
    plan.apply_override(&mut applied);
    assert_eq!(applied.meta.tls_spoof.as_deref(), Some("decoy.example"));
    assert_eq!(applied.meta.tls_spoof_method.as_deref(), Some("wrong-ack"));
    for (config, needle) in [
        (
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"rules":[{"action":"route-options","tls_spoof_method":"wrong-ack"}]}}"#,
            "spoof_method requires spoof",
        ),
        (
            r#"{"outbounds":[{"type":"direct","tag":"d"}],
                "route":{"rules":[{"action":"route-options","tls_fragment":true,
                                    "tls_record_fragment":true}]}}"#,
            "mutually exclusive",
        ),
    ] {
        let error = option::parse(config).unwrap_err().to_string();
        assert!(error.contains(needle), "{error}");
    }
}

#[test]
fn final_implicit_direct_and_endpoint_only() {
    // No outbounds: implicit direct (manager Initialize).
    let engine = Engine::new(option::parse(r#"{}"#).unwrap());
    assert_eq!(decision_tag(&engine, &target("example.com")), "direct");
    assert!(matches!(
        engine.kind_clone("direct"),
        Some(option::OutboundKind::Direct { .. })
    ));
    // Endpoint-only: default is still implicit direct, never
    // the endpoint; final naming the endpoint uses it.
    let engine = Engine::new(
        option::parse(
            r#"{"endpoints":[{"type":"wireguard","tag":"wg",
                "address":["172.16.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "peers":[{"address":"203.0.113.1","port":51820,
                          "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                          "allowed_ips":["0.0.0.0/0"]}]}]}"#,
        )
        .unwrap(),
    );
    assert_eq!(decision_tag(&engine, &target("example.com")), "direct");
    // Named final that does not exist errors at parse.
    let error = option::parse(r#"{"route":{"final":"direct"}}"#)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("default outbound not found: direct"),
        "{error}"
    );
}

#[test]
fn pass_only_direct_or_selector_selected() {
    // Selector selected=pass continues; urltest/loadbalance
    // whose leaf would be pass do not (isPassOutbound), and
    // checking does not consume their selection.
    let engine = Engine::new(
        option::parse(
            r#"{"outbounds":[
                 {"type":"pass","tag":"pass"},
                 {"type":"direct","tag":"direct"},
                 {"type":"block","tag":"block"},
                 {"type":"selector","tag":"sel","outbounds":["pass","direct"],"default":"pass"},
                 {"type":"urltest","tag":"auto","outbounds":["pass"]},
                 {"type":"loadbalance","tag":"lb","outbounds":["pass"]}],
                "route":{"rules":[
                  {"domain_suffix":"a.test","action":"route","outbound":"sel"},
                  {"domain_suffix":"b.test","action":"route","outbound":"auto"},
                  {"domain_suffix":"c.test","action":"route","outbound":"lb"}],
                  "final":"block"}}"#,
        )
        .unwrap(),
    );
    assert_eq!(decision_tag(&engine, &target("x.a.test")), "block");
    assert_eq!(decision_tag(&engine, &target("x.b.test")), "pass");
    assert_eq!(decision_tag(&engine, &target("x.c.test")), "pass");
}

#[test]
fn rule_disabled_toggle_by_uuid() {
    let engine = Engine::new(
        option::parse(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},
                             {"type":"block","tag":"block"}],
                "route":{"rules":[{"action":"route","outbound":"block"}],
                         "final":"direct"}}"#,
        )
        .unwrap(),
    );
    assert_eq!(decision_tag(&engine, &target("example.com")), "block");
    let uuid = engine.route_manager().rule_uuid(0).unwrap().to_string();
    assert_eq!(uuid.len(), 36);
    assert!(engine.toggle_rule_status(&uuid));
    assert_eq!(decision_tag(&engine, &target("example.com")), "direct");
    assert!(engine.toggle_rule_status(&uuid));
    assert_eq!(decision_tag(&engine, &target("example.com")), "block");
    assert!(!engine.toggle_rule_status("no-such-uuid"));
}

#[test]
fn find_process_gating() {
    // No process condition and no find_process: owner finder
    // must not run. A package condition enables owner level;
    // find_process enables path level.
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let make = |config: &str| {
        let engine = Engine::new(option::parse(config).unwrap());
        let calls = calls.clone();
        engine.set_owner_finder(Some(Arc::new(move |_, _, _, _, _| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            None
        })));
        engine
    };
    let mut flow = target("example.com");
    flow.meta.source_ip = Some("127.0.0.1".parse().unwrap());
    flow.meta.source_port = Some(12345);
    let engine = make(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#);
    assert_eq!(engine.route_manager().find_process_level(), 0);
    let _ = engine.route_manager().route_plan(&flow, 0, false).unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    let engine = make(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"package_name":"com.example","outbound":"direct"}]}}"#,
    );
    assert_eq!(engine.route_manager().find_process_level(), 1);
    let _ = engine.route_manager().route_plan(&flow, 0, false).unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    let engine = make(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"find_process":true}}"#,
    );
    assert_eq!(engine.route_manager().find_process_level(), 2);
}
#[test]
fn route_only_addresses_promoted_only_for_ip_only_outbounds() {
    // reF1nd resolveOutbound: direct (flow) drops route-only
    // addresses and re-resolves via its domain_resolver; a
    // domain proxy (socks5) drops them and forwards the
    // domain; only IPOnly leaves (socks4) dial them.
    // Official route_only promotes for direct too — that is
    // the intentional deviation.
    let engine = Engine::new(
        option::parse(
            r#"{"outbounds":[
                {"type":"direct","tag":"direct"},
                {"type":"bridge","tag":"bridge"},
                {"type":"socks","tag":"proxy","server":"192.0.2.1","server_port":1080},
                {"type":"socks","tag":"socks4","version":"4","server":"192.0.2.1","server_port":1080}
            ]}"#,
        )
        .unwrap(),
    );
    let plan_for = |tag: &str| RoutePlan::terminal(RouteDecision::Outbound(tag.into()));
    for tag in ["direct", "bridge", "proxy"] {
        let mut flow = target("example.com");
        flow.meta.route_only_destination_ips = vec!["203.0.113.7".parse().unwrap()];
        engine
            .route_manager()
            .promote_route_only_addresses(&mut flow, &plan_for(tag));
        assert!(flow.meta.destination_ips.is_empty(), "{tag}");
        assert!(flow.meta.route_only_destination_ips.is_empty(), "{tag}");
    }
    let mut flow = target("example.com");
    flow.meta.route_only_destination_ips = vec!["203.0.113.7".parse().unwrap()];
    engine
        .route_manager()
        .promote_route_only_addresses(&mut flow, &plan_for("socks4"));
    assert_eq!(
        flow.meta.destination_ips,
        vec!["203.0.113.7".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn ip_version_uses_resolved_and_rewritten_destination_family() {
    // D06 matrix. A resolved address is the family seen by the
    // re-walk for both route_only values. A later rewrite replaces
    // that family instead of inheriting the original literal.
    let engine = Engine::new(option::parse("{}").unwrap());
    let matches = |target: &common::Target, version| {
        engine.conditions_match(
            &option::Conditions {
                ip_version: Some(version),
                ..Default::default()
            },
            target,
            false,
        )
    };

    let mut resolved_v4 = target("resolved.test");
    resolved_v4.meta.response_ips = vec!["192.0.2.7".parse().unwrap()];
    resolved_v4.meta.destination_ips = resolved_v4.meta.response_ips.clone();
    assert!(matches(&resolved_v4, 4));
    assert!(!matches(&resolved_v4, 6));

    let mut resolved_v6 = target("resolved.test");
    resolved_v6.meta.response_ips = vec!["2001:db8::7".parse().unwrap()];
    resolved_v6.meta.route_only_destination_ips = resolved_v6.meta.response_ips.clone();
    assert!(matches(&resolved_v6, 6));
    assert!(!matches(&resolved_v6, 4));

    let mut rewritten_domain = target("192.0.2.7");
    rewritten_domain.override_host("rewritten.test");
    assert!(!matches(&rewritten_domain, 4));
    assert!(!matches(&rewritten_domain, 6));

    let mut rewritten_v6 = target("192.0.2.7");
    rewritten_v6.override_host("2001:db8::7");
    assert!(!matches(&rewritten_v6, 4));
    assert!(matches(&rewritten_v6, 6));
    // Distinguish the three metadata sources and query-type dispatch.
    let mut response = target("reply.test");
    response.meta.response_ips = vec!["2001:db8::1".parse().unwrap()];
    assert!(matches(&response, 6));
    response.meta.route_only_destination_ips = vec!["192.0.2.1".parse().unwrap()];
    assert!(matches(&response, 4));
    assert!(!matches(&response, 6));
    response.meta.destination_ips = vec!["2001:db8::2".parse().unwrap()];
    assert!(matches(&response, 6));
    response.meta.preferred_by_dns_context = true;
    for qtype in [Some(4), Some(6), None] {
        response.meta.original_ip_version = qtype;
        for version in [4, 6] {
            assert_eq!(matches(&response, version), qtype == Some(version));
        }
    }
}

// The two listeners share a port. A byte returned by the receiving
// socket proves which address was dialed independently of route metadata.
#[tokio::test]
async fn ip_version_route_walk_and_direct_destination() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = v4.local_addr().unwrap().port();
    let v6 = TcpListener::bind(("::1", port)).await.unwrap();
    for (family, listener) in [(4, v4), (6, v6)] {
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                stream.write_u8(family).await.unwrap();
            }
        });
    }
    for (family, addr, other) in [(4, "127.0.0.1", "::1"), (6, "::1", "127.0.0.1")] {
        let opposite = 10 - family;
        for (case, host, action, expected) in [
            (
                "resolve",
                "route.test",
                format!(
                    r#"{{"action":"resolve","server":"lookup","strategy":"ipv{family}_only","route_only":false}}"#
                ),
                family,
            ),
            (
                "route_only",
                "route.test",
                format!(
                    r#"{{"action":"resolve","server":"lookup","strategy":"ipv{family}_only","route_only":true}}"#
                ),
                opposite,
            ),
            (
                "rewrite",
                other,
                format!(r#"{{"action":"route-options","override_address":"{addr}"}}"#),
                family,
            ),
        ] {
            // Check the old family first so retaining it after a rewrite fails.
            let config = format!(
                r#"{{
                "dns":{{"servers":[
                    {{"type":"hosts","tag":"lookup","predefined":{{"route.test":["{addr}"]}}}},
                    {{"type":"hosts","tag":"egress","predefined":{{"route.test":["{other}"]}}}}
                ],"final":"lookup"}},
                "outbounds":[{{"type":"direct","tag":"ok","domain_resolver":"egress"}},
                    {{"type":"block","tag":"miss"}}],
                "route":{{"rules":[{action},{{"ip_version":{opposite},"outbound":"miss"}},
                    {{"ip_version":{family},"outbound":"ok"}}],"final":"miss"}}
            }}"#
            );
            let engine = Engine::new(option::parse(&config).unwrap());
            let mut original = target(host);
            original.port = port;
            let mut routed = original.clone();
            let plan = engine.route_async(&mut routed).await.unwrap();
            let hit = plan.decision == Some(RouteDecision::Outbound("ok".into()));
            let actual = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                let mut stream = engine.dial(&original).await.ok()?;
                stream.read_u8().await.ok()
            })
            .await
            .unwrap();
            eprintln!(
                "D06 case={case} family={family} hit={hit} expected={expected} actual={actual:?}"
            );
            assert!(hit, "{case} v{family}");
            assert_eq!(actual, Some(expected), "{case} v{family}");
            engine.close_tasks();
        }
    }
}

#[test]
fn gateway_mac_address_match_and_no_match() {
    let engine = Engine::new(option::parse("{}").unwrap());
    let conditions = option::Conditions {
        gateway_mac_address: vec!["AA-BB-CC-DD-EE-FF".into(), "not-a-mac".into()],
        ..Default::default()
    };
    let mut target = common::Target {
        host: "example.com".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    // No gateway MACs resolved (unsupported platform /
    // empty neighbor table): never matches.
    assert!(!engine.conditions_match(&conditions, &target, false));
    // Normalized equality across MAC spellings.
    target.meta.gateway_mac_addresses = vec!["aa:bb:cc:dd:ee:ff".into()];
    assert!(engine.conditions_match(&conditions, &target, false));
    // A different gateway does not match.
    target.meta.gateway_mac_addresses = vec!["00:11:22:33:44:55".into()];
    assert!(!engine.conditions_match(&conditions, &target, false));
    // Host-environment injection feeds the same field.
    let env = common::HostEnvironment {
        gateway_mac_addresses: vec!["aa:bb:cc:dd:ee:ff".into()],
        ..Default::default()
    };
    target.meta.gateway_mac_addresses.clear();
    target.meta.apply_host_environment(&env);
    assert!(engine.conditions_match(&conditions, &target, false));
}
#[test]
fn address_and_port_groups_are_or() {
    // rule_abstract.go evaluateGroups: domain OR
    // ip_cidr, source_ip_cidr OR source_ip_is_private,
    // port OR port_range, source_port OR range.
    let engine = Engine::new(option::parse("{}").unwrap());
    let mut target = common::Target {
        host: "example.com".into(),
        port: 8443,
        network: "tcp".into(),
        inbound: "in".into(),
        meta: common::TargetMeta {
            source_ip: Some("192.168.1.2".parse().unwrap()),
            source_port: Some(50000),
            response_ips: vec!["203.0.113.9".parse().unwrap()],
            ..Default::default()
        },
    };
    let conditions = option::Conditions {
        domain_suffix: vec!["example.com".into()],
        ip_cidr: vec!["198.51.100.0/24".into()],
        source_ip_cidr: vec!["10.0.0.0/8".into()],
        source_ip_is_private: true,
        port: vec![443],
        port_range: vec!["8000:9000".into()],
        source_port: vec![1234],
        source_port_range: vec!["40000:60000".into()],
        ..Default::default()
    };
    assert!(engine.conditions_match(&conditions, &target, false));
    // Neither side of the destination group matches.
    target.host = "other.org".into();
    assert!(!engine.conditions_match(&conditions, &target, false));
    // IP side alone satisfies it.
    target.meta.response_ips = vec!["198.51.100.7".parse().unwrap()];
    assert!(engine.conditions_match(&conditions, &target, false));
    // ip_is_private covers multicast / unspecified
    // (!IsPublicAddr), and an absent source address.
    assert!(route::ruleset::is_private_ip("224.0.0.1".parse().unwrap()));
    assert!(route::ruleset::is_private_ip("0.0.0.0".parse().unwrap()));
    assert!(!route::ruleset::is_private_ip(
        "203.0.113.1".parse().unwrap()
    ));
    let private_source = option::Conditions {
        source_ip_is_private: true,
        ..Default::default()
    };
    target.meta.source_ip = None;
    assert!(engine.conditions_match(&private_source, &target, false));
}

#[test]
fn preferred_by_and_dns_server_groups() {
    let engine = Engine::new(
        option::parse(
            r#"{"dns":{"servers":[
                {"type":"local","tag":"local"},
                {"type":"udp","tag":"remote","server":"192.0.2.53"}
            ],"final":"local"},
            "endpoints":[{"type":"wireguard","tag":"wg",
                "address":["10.0.0.2/32"],
                "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "allowed_ips":["10.9.0.0/16"]}]}]}"#,
        )
        .unwrap(),
    );
    let mut target = common::Target {
        host: "10.9.1.1".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "in".into(),
        meta: common::TargetMeta {
            dns_servers: vec!["192.168.1.1".parse().unwrap()],
            dns_search_domains: vec!["Corp.Example".into()],
            ..Default::default()
        },
    };
    // Route preferred_by: wireguard allowed_ips cover
    // the destination.
    let by_wg = option::Conditions {
        preferred_by: vec!["wg".into()],
        ..Default::default()
    };
    assert!(engine.conditions_match(&by_wg, &target, false));
    target.host = "203.0.113.1".into();
    assert!(!engine.conditions_match(&by_wg, &target, false));
    // DNS preferred_by: local transport prefers
    // .local / neighbor domains.
    target.host = "printer.local".into();
    target.meta.preferred_by_dns_context = true;
    let by_local = option::Conditions {
        preferred_by: vec!["local".into()],
        ..Default::default()
    };
    assert!(engine.conditions_match(&by_local, &target, false));
    // dns_server_address: AND across entries; a remote
    // transport has no configuration and never matches.
    let mut address = option::Conditions::default();
    address
        .dns_server_address
        .insert("local".into(), vec!["192.168.0.0/16".into()]);
    assert!(engine.conditions_match(&address, &target, false));
    address
        .dns_server_address
        .insert("remote".into(), vec!["0.0.0.0/0".into()]);
    assert!(!engine.conditions_match(&address, &target, false));
    // dns_search_domain canonicalizes case / dot.
    let mut search = option::Conditions::default();
    search
        .dns_search_domain
        .insert("local".into(), vec!["corp.example.".into()]);
    assert!(engine.conditions_match(&search, &target, false));
}

fn engine(config: &str) -> Arc<Engine> {
    Engine::new(option::parse(config).unwrap())
}

const WG: &str = r#"{"type":"wireguard","tag":"wg","on_demand":true,
    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "address":["10.0.0.2/32"],
    "peers":[{"address":"127.0.0.1","port":51820,
      "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "allowed_ips":["0.0.0.0/0"]}]}"#;

#[test]
fn unreferenced_on_demand_endpoint_not_in_set() {
    let engine = engine(&format!(
        r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
            "endpoints":[{WG}],
            "route":{{"final":"direct"}}}}"#
    ));
    let referenced = engine.route_manager().compute_references();
    assert!(referenced.outbounds.contains("direct"));
    assert!(!referenced.outbounds.contains("wg"));
    assert!(!engine.route_manager().endpoint_keep_idle("wg"));
}

#[test]
fn route_rule_and_selector_selection_reference_endpoint() {
    let engine = engine(&format!(
        r#"{{"outbounds":[
              {{"type":"direct","tag":"direct"}},
              {{"type":"selector","tag":"sel","outbounds":["direct","wg"],"default":"direct"}}],
            "endpoints":[{WG}],
            "route":{{"rules":[{{"domain":["example.com"],"outbound":"sel"}}],
                      "final":"direct"}}}}"#
    ));
    // Selector currently picks direct: wg unreferenced.
    assert!(!engine
        .route_manager()
        .compute_references()
        .outbounds
        .contains("wg"));
    engine.select("sel", "wg").unwrap();
    let referenced = engine.route_manager().compute_references();
    assert!(referenced.outbounds.contains("sel"));
    assert!(referenced.outbounds.contains("wg"));
    assert!(engine.route_manager().endpoint_keep_idle("wg"));
}

#[test]
fn realm_stun_resolver_references_endpoint() {
    // 130: only reference path is hy2 inbound realm
    // stun_domain_resolver -> dns server detour wg.
    let engine = engine(&format!(
        r#"{{"dns":{{"servers":[
                {{"type":"udp","tag":"stun-dns","server":"8.8.8.8","detour":"wg"}}],
              "final":"stun-dns"}},
            "inbounds":[{{"type":"hysteria2","tag":"hy2-in",
              "listen":"127.0.0.1","listen_port":8443,
              "users":[{{"password":"x"}}],
              "tls":{{"enabled":true,"certificate_path":"/tmp/c.pem",
                      "key_path":"/tmp/k.pem"}},
              "realm":{{"server_url":"https://realm.example",
                        "realm_id":"r1",
                        "stun_servers":["stun.example:3478"],
                        "stun_domain_resolver":"stun-dns"}}}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "endpoints":[{WG}],
            "route":{{"final":"direct"}}}}"#
    ));
    let referenced = engine.route_manager().compute_references();
    assert!(referenced.outbounds.contains("wg"), "{referenced:?}");
}

#[test]
fn clash_mode_shadowing_and_never_match() {
    let engine = engine(&format!(
        r#"{{"experimental":{{"clash_api":{{"external_controller":"127.0.0.1:9090",
              "default_mode":"Rule"}}}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "endpoints":[{WG}],
            "route":{{"rules":[
                {{"clash_mode":"Global","outbound":"wg"}},
                {{"clash_mode":"Rule","outbound":"direct"}}],
              "final":"wg"}}}}"#
    ));
    // Rule mode: Global rule never matches, Rule rule
    // always matches and shadows final=wg.
    let referenced = engine.route_manager().compute_references();
    assert!(referenced.outbounds.contains("direct"));
    assert!(!referenced.outbounds.contains("wg"), "{referenced:?}");
    engine.set_clash_mode("Global");
    let referenced = engine.route_manager().compute_references();
    assert!(referenced.outbounds.contains("wg"));
    assert!(!referenced.outbounds.contains("direct"), "{referenced:?}");
}

#[test]
fn dns_transport_detour_and_endpoint_bound_reference() {
    let engine = engine(&format!(
        r#"{{"dns":{{"servers":[
                {{"type":"udp","tag":"remote","server":"8.8.8.8","detour":"wg"}}],
              "final":"remote"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "endpoints":[{WG}],
            "route":{{"final":"direct"}}}}"#
    ));
    let referenced = engine.route_manager().compute_references();
    assert!(referenced.transports.contains("remote"));
    assert!(referenced.outbounds.contains("wg"));
}

#[test]
fn non_on_demand_endpoint_always_referenced_and_detour_closure() {
    let engine = engine(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "endpoints":[
              {"type":"wireguard","tag":"wg2",
               "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
               "address":["10.0.0.2/32"],"detour":"wg",
               "peers":[{"address":"127.0.0.1","port":51820,
                 "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                 "allowed_ips":["0.0.0.0/0"]}]},
              {"type":"wireguard","tag":"wg","on_demand":true,
               "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
               "address":["10.0.0.3/32"],
               "peers":[{"address":"127.0.0.1","port":51820,
                 "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                 "allowed_ips":["0.0.0.0/0"]}]}],
            "route":{"final":"direct"}}"#,
    );
    // wg2 (not on-demand) always referenced; its detour
    // keeps the on-demand wg referenced too.
    let referenced = engine.route_manager().compute_references();
    assert!(referenced.outbounds.contains("wg2"));
    assert!(referenced.outbounds.contains("wg"));
}

struct FakeEndpoint {
    keep: AtomicBool,
}
impl adapter::Endpoint for FakeEndpoint {
    fn dial_tcp<'a>(
        &'a self,
        _dst: SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async { Err(msg("fake")) })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async { Err(msg("fake")) })
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.keep.store(keep, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn update_references_drives_keep_idle() {
    let engine = engine(&format!(
        r#"{{"outbounds":[
              {{"type":"direct","tag":"direct"}},
              {{"type":"selector","tag":"sel","outbounds":["direct","wg"],"default":"wg"}}],
            "endpoints":[{WG}],
            "route":{{"final":"sel"}}}}"#
    ));
    let fake = Arc::new(FakeEndpoint {
        keep: AtomicBool::new(false),
    });
    engine
        .insert_running_endpoint("wg", fake.clone() as Arc<dyn adapter::Endpoint>)
        .await;
    engine.route_manager().update_references();
    assert!(fake.keep.load(Ordering::SeqCst), "referenced keeps idle");
    engine.select("sel", "direct").unwrap();
    // select() itself recomputes (trigger wiring).
    assert!(
        !fake.keep.load(Ordering::SeqCst),
        "unreferenced suspends via select trigger"
    );
}
