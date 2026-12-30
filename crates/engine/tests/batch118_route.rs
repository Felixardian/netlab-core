//! JSON -> option validation -> actual route plans. Fixtures are synthetic.
//! Match expectations from reF1nd-testing 846ffdc, route/rule.NewRule.
use adapter::RouteDecision;
use common::{Target, TargetMeta};
use engine::Engine;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

fn engine(config: Value) -> Arc<Engine> {
    let engine = Engine::new(option::parse(&config.to_string()).unwrap());
    assert_eq!(engine.construction_error(), None);
    engine
}

fn target(host: &str, port: u16) -> Target {
    Target {
        host: host.into(),
        port,
        network: "tcp".into(),
        inbound: String::new(),
        meta: TargetMeta {
            source_ip: Some("192.0.2.5".parse().unwrap()),
            source_port: Some(50000),
            process_name: Some("Tool".into()),
            process_path: Some("/app/Tool".into()),
            package_name: Some("net.lab".into()),
            network_type: Some("wifi".into()),
            wifi_ssid: Some("Lab".into()),
            ..Default::default()
        },
    }
}

#[test]
fn reference_match_matrix() {
    let mut errors = Vec::new();
    for line in include_str!("data/batch118.jsonl").lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let id = case["id"].as_str().unwrap();
        let e = engine(json!({"route":{"rules":[case["rule"]]}}));
        let mut t = target(
            case["host"].as_str().unwrap(),
            case["port"].as_u64().unwrap().try_into().unwrap(),
        );
        t.meta.sniffed_domain = case["sniff"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        t.meta.wifi_bssid = case["bssid"].as_str().map(str::to_owned);
        // The reference fixture was measured on macOS. Linux and mobile
        // compare literal process paths and names byte for byte.
        let want = case["want"].as_bool().unwrap()
            && (!id.starts_with("fold-") || cfg!(any(target_os = "macos", windows)));
        let decision = e.route_decision(&t).unwrap();
        let expected = if want {
            RouteDecision::reject_default()
        } else {
            RouteDecision::Outbound("direct".into())
        };
        if decision != expected {
            errors.push(format!("{id}: {decision:?} expected {expected:?}"));
        }
    }
    assert!(errors.is_empty(), "bad cases {errors:?}");
}

#[test]
fn terminal_order_and_inline_set_groups() {
    let e = engine(
        json!({"outbounds":[{"type":"direct","tag":"first"},{"type":"direct","tag":"last"}],
 "route":{"final":"last","rule_set":[{"type":"inline","tag":"sites","rules":[{"domain_suffix":"lab.test"}]}],
 "rules":[{"port":53,"action":"hijack-dns"},
 {"rule_set":"sites","domain":"also.test","network":"tcp","outbound":"first"},
 {"port":443,"action":"reject","method":"reply","no_drop":true}]}}),
    );
    assert!(e.rule_set_loaded("sites"));
    for (host, port, index, decision) in [
        ("a.lab.test", 53, Some(0), RouteDecision::HijackDns),
        (
            "a.lab.test",
            443,
            Some(1),
            RouteDecision::Outbound("first".into()),
        ),
        (
            "also.test",
            443,
            Some(1),
            RouteDecision::Outbound("first".into()),
        ),
        (
            "outside.test",
            443,
            Some(2),
            RouteDecision::Reject {
                method: common::RejectMethod::Reply,
                no_drop: true,
            },
        ),
        (
            "outside.test",
            80,
            None,
            RouteDecision::Outbound("last".into()),
        ),
    ] {
        let plan = e
            .route_manager()
            .route_plan(&target(host, port), 0, true)
            .unwrap();
        assert_eq!(
            (plan.matched_rule, plan.decision),
            (index, Some(decision)),
            "{host}:{port}"
        );
    }
    let mut udp = target("a.lab.test", 80);
    udp.network = "udp".into();
    assert_eq!(
        e.route_decision(&udp).unwrap(),
        RouteDecision::Outbound("last".into())
    );
}

#[test]
fn nonterminal_resume_and_default() {
    let e = engine(
        json!({"outbounds":[{"type":"direct","tag":"first"},{"type":"direct","tag":"last"}],
 "route":{"rules":[{"action":"sniff","sniffer":"tls","timeout":"200ms"},
 {"action":"resolve","strategy":"ipv4_only","route_only":true,"timeout":"1s"},
 {"action":"route","outbound":"last","port":443,"override_port":8443}]}}),
    );
    let router = e.route_manager();
    let mut t = target("a.lab.test", 443);
    let first = router.route_plan(&t, 0, true).unwrap();
    assert!(first.decision.is_none());
    let sniff = first.sniff.unwrap();
    assert_eq!(
        (sniff.rule_index, sniff.timeout),
        (0, Duration::from_millis(200))
    );
    assert_eq!(sniff.sniffers, ["tls"]);
    t.meta.protocol = Some("tls".into());
    let next = router.route_plan(&t, 0, true).unwrap();
    assert!(next.decision.is_none());
    let resolve = next.resolve.unwrap();
    assert!(resolve.route_only);
    assert_eq!(
        (resolve.rule_index, resolve.timeout),
        (1, Duration::from_secs(1))
    );
    assert_eq!(resolve.strategy.as_deref(), Some("ipv4_only"));
    t.meta.resolved_rules.push(1);
    let done = router.route_plan(&t, 0, true).unwrap();
    assert_eq!(
        (done.matched_rule, done.override_port, done.decision),
        (Some(2), 8443, Some(RouteDecision::Outbound("last".into())))
    );
    let ip = router
        .route_plan(&target("192.0.2.1", 25), 0, true)
        .unwrap();
    assert_eq!(ip.decision, Some(RouteDecision::Outbound("first".into())));
    assert!(ip.sniff.is_none() && ip.resolve.is_none());
}

fn error(config: Value) -> String {
    option::parse(&config.to_string()).unwrap_err().to_string()
}

#[test]
fn nested_leaves_require_conditions_even_under_inversion() {
    for leaf in [
        json!({}),
        json!({"invert":true}),
        json!({"ip_version":0}),
        json!({"domain_match_strategy":"as_is"}),
        json!({"domain":[]}),
        json!({"network_is_expensive":false}),
    ] {
        let config = json!({"route":{"rules":[{"type":"logical","mode":"and","action":"reject",
 "rules":[{"network":"tcp"},{"type":"logical","mode":"or","rules":[leaf]}]}]}});
        let message = error(config);
        assert!(
            message.contains("missing conditions"),
            "{leaf} => {message}"
        );
    }
    for sub in [
        json!({"port":1,"action":""}),
        json!({"port":1,"outbound":null}),
        json!({"port":1,"no_drop":false}),
    ] {
        let config = json!({"route":{"rules":[{"type":"logical","mode":"and","action":"reject","rules":[sub]}]}});
        assert!(error(config).contains("not supported in nested rules"));
    }
    // Top-level action-only rules and port zero remain valid.
    engine(
        json!({"route":{"rules":[{"action":"sniff"},{"type":"logical","mode":"and","rules":[{"port":0}],"action":"reject"}]}}),
    );
}

#[test]
fn inline_sets_require_nonempty_match_rules() {
    for children in [
        json!([]),
        json!([{}]),
        json!([{"invert":true}]),
        json!([{"type":"logical","mode":"and","rules":[]}]),
        json!([{"type":"logical","mode":"or","rules":[{"port":1},{}]}]),
    ] {
        let message = error(json!({"route":{"rule_set":[{"tag":"s","rules":children}]}}));
        assert!(
            message.contains("empty inline rule-set") || message.contains("missing conditions"),
            "{children}: {message}"
        );
    }
    assert!(option::parse_plain_rule_set(br#"{"version":5,"rules":[{"invert":true}]}"#).is_err());
    assert!(option::parse_plain_rule_set(br#"{"version":5,"rules":[]}"#)
        .unwrap()
        .is_empty());
}

#[test]
fn port_ranges_use_decimal_endpoints_without_signs() {
    for key in ["port_range", "source_port_range"] {
        for bad in ["+80:90", "80:+90", "-1:2", "1:65536", "80", "1:2:3", " 80:"] {
            let msg = error(json!({"route":{"rules":[{(key):bad,"action":"reject"}]}}));
            assert!(msg.contains(key), "{bad}: {msg}");
        }
    }
    // NewPortRangeItem keeps a reversed interval; its inclusive match is always false.
    let e = engine(json!({"route":{"rules":[{"port_range":"100:80","action":"reject"}]}}));
    for port in [0, 80, 90, 100, 65535] {
        assert_eq!(
            e.route_decision(&target("lab.test", port)).unwrap(),
            RouteDecision::Outbound("direct".into())
        );
    }
}

#[test]
fn logical_domain_strategy_inherits_through_as_is() {
    let child = json!({"domain":"api.lab.test","domain_match_strategy":"as_is"});
    let parent = json!({"type":"logical","mode":"and","rules":[child],
 "domain_match_strategy":"as_is","action":"reject"});
    let mut t = target("api.lab.test", 443);
    t.meta.sniffed_domain = Some("sniff.test".into());
    let e =
        engine(json!({"route":{"default_domain_match_strategy":"prefer_fqdn","rules":[parent]}}));
    assert_eq!(
        e.route_decision(&t).unwrap(),
        RouteDecision::reject_default()
    );
    let bad = json!({"type":"logical","mode":"and","rules":[{"port":1}],"domain_match_strategy":"bogus","action":"reject"});
    assert!(error(json!({"route":{"rules":[bad]}})).contains("domain_match_strategy"));
    // A parent's strategy cannot turn an empty leaf into a valid condition.
    assert!(error(json!({"route":{"rules":[{"type":"logical","mode":"and","rules":[{}],"domain_match_strategy":"fqdn_only","action":"reject"}]}})).contains("missing conditions"));
}

#[test]
fn headless_strategy_affects_source_matching_and_blocks_lossy_binary_output() {
    let rule = json!({"type":"logical","mode":"and","domain_match_strategy":"fqdn_only",
 "rules":[{"type":"logical","mode":"or","rules":[{"domain":"api.lab.test"}]},
 {"domain":"sniff.test","domain_match_strategy":"sniffhost_only"}]});
    let e = engine(json!({"route":{"rule_set":[{"tag":"s","rules":[rule]}],
 "rules":[{"rule_set":"s","action":"reject"}]}}));
    let mut t = target("api.lab.test", 443);
    t.meta.sniffed_domain = Some("sniff.test".into());
    assert_eq!(
        e.route_decision(&t).unwrap(),
        RouteDecision::reject_default()
    );
    t.meta.sniffed_domain = None;
    assert_eq!(
        e.route_decision(&t).unwrap(),
        RouteDecision::Outbound("direct".into())
    );
    for item in [
        rule,
        json!({"domain":"lab.test","domain_match_strategy":"prefer_fqdn"}),
    ] {
        let parsed = option::parse_headless_rule(&item).unwrap();
        assert!(route::srs::write_srs(&[parsed])
            .unwrap_err()
            .to_string()
            .contains("domain_match_strategy"));
    }
    let plain =
        option::parse_headless_rule(&json!({"domain":"lab.test","domain_match_strategy":"as_is"}))
            .unwrap();
    route::srs::write_srs(&[plain]).unwrap();
}

#[test]
fn rule_set_source_key_and_missing_references() {
    let mut config = json!({"route":{"rule_set":[{"tag":"s","rules":[{"ip_cidr":"192.0.2.0/24"}]}],
 "rules":[{"rule_set":"s","rule_set_ipcidr_match_source":true,"action":"reject"}]}});
    let msg = error(config.clone());
    assert!(
        msg.contains("rule_set_ipcidr_match_source") && msg.contains("deprecated"),
        "{msg}"
    );
    config["route"]["rules"][0] =
        json!({"rule_set":"s","rule_set_ip_cidr_match_source":true,"action":"reject"});
    let e = engine(config);
    assert_eq!(
        e.route_decision(&target("lab.test", 443)).unwrap(),
        RouteDecision::reject_default()
    );
    let msg = error(json!({"route":{"rules":[{"rule_set":"missing","action":"reject"}]}}));
    assert!(msg.contains("unknown rule-set: missing"), "{msg}");
}

#[test]
fn reports_independent_rule_failures_by_original_path() {
    let config = json!({"route":{"final":"nowhere","rules":[
 {"ip_version":5,"action":"bad"},
 {"action":"reject","wifi_bssid":42},
 {"type":"logical","mode":"and","action":"reject","rules":[{},
 {"type":"logical","mode":"or","rules":[{"action":"sniff"},{"port":-1}]}]},
 {"outbound":"gone"},{"rule_set":"ok","action":"reject"}],
 "rule_set":[{"tag":"ok","rules":[{"port":1}]},{"tag":"empty","rules":[]},{"tag":"bad","rules":42}]}});
    let message = error(config.clone());
    for problem in [
        "route.rules[0]",
        "ip_version must be 4 or 6",
        "unknown rule action: bad",
        "route.rules[1]",
        "wifi_bssid: wrong type",
        "route.rules[2].rules[0]: nested route rule: missing conditions",
        "route.rules[2].rules[1].rules[0]: rule action is not supported in nested rules",
        "route.rules[2].rules[1].rules[1]: port out of range",
        "route.rule_set[1]: empty inline rule-set",
        "route.rule_set[2]: inline rule_set: rules must be an array",
        "rule outbound references unknown outbound: gone",
        "default outbound not found: nowhere",
    ] {
        assert!(
            message.contains(problem),
            "missing {problem:?} in {message}"
        );
    }
    assert_eq!(message.matches("empty inline rule-set").count(), 1);
    assert!(!message.contains("unknown rule-set: ok"), "{message}");
    let fragment = option::check_fragment(&config.to_string())
        .unwrap_err()
        .to_string();
    assert!(
        fragment.contains("route.rules[2].rules[1].rules[1]"),
        "{fragment}"
    );
    assert!(!fragment.contains("unknown outbound"), "{fragment}");
    // A broken section header must not hide structural rule errors.
    let msg = error(json!({"route":{"bad_key":false,"rules":[{"action":"bad"}],"rule_set":false}}));
    for needle in [
        "bad_key",
        "unknown rule action: bad",
        "route.rule_set must be an array",
    ] {
        assert!(msg.contains(needle), "{msg}");
    }
}
