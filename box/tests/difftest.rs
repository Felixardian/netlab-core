//! Differential corpus against official sing-box semantics
//! (stage-5 batch E). Each case states the behavior official
//! `~/workspace/ref/sb-sbr` (SBR branch, base v1.15.0-beta.1)
//! exhibits, derived from its source, and asserts this kernel
//! agrees. This is an expectation corpus, not a live diff
//! against the Go binary (that is the interop workflow);
//! when a case fails, either the kernel regressed or the
//! stated official expectation is wrong — fix one, never
//! just flip the expectation to match.
//!
//! Coverage: config check accept/reject (`option::parse`,
//! official `option/*.go` unmarshal + box.New validation),
//! route decisions (official `route/route.go` first-match,
//! `route/rule/rule_default.go` conditions, default outbound
//! from `adapter/outbound/manager.go`), DNS server selection
//! (official `dns/router.go` rule walk + final).
//!
//! Runs in CI via `cargo nextest run --workspace` (ci.yaml
//! test job); no network, no listeners.

use engine::RouteDecision;
use singbox::dns::{Message, TYPE_A, TYPE_AAAA};
use singbox::Engine;

// ---------- config check: accept / reject ----------

/// (name, config, official accepts?)
const CONFIG_CASES: &[(&str, &str, bool)] = &[
    // box.New with empty options: implicit direct outbound.
    ("empty", "{}", true),
    ("log level", r#"{"log":{"level":"debug"}}"#, true),
    // option/log.go: unknown level is a parse error.
    ("log level invalid", r#"{"log":{"level":"verbose"}}"#, false),
    // Unknown top-level keys fail (strict unmarshal).
    ("unknown top key", r#"{"nosuch":{}}"#, false),
    // ntp enabled without server: default time.apple.com
    // (sing common/ntp NewService), must accept.
    ("ntp default server", r#"{"ntp":{"enabled":true}}"#, true),
    (
        "direct outbound",
        r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#,
        true,
    ),
    (
        "unknown outbound type",
        r#"{"outbounds":[{"type":"nosuchtype","tag":"d"}]}"#,
        false,
    ),
    (
        "duplicate outbound tag",
        r#"{"outbounds":[{"type":"direct","tag":"a"},{"type":"direct","tag":"a"}]}"#,
        false,
    ),
    (
        "unknown inbound type",
        r#"{"inbounds":[{"type":"nosuchtype","tag":"i"}]}"#,
        false,
    ),
    // Port fields are uint16 in option structs.
    (
        "listen port overflow",
        r#"{"inbounds":[{"type":"mixed","tag":"i","listen_port":70000}]}"#,
        false,
    ),
    // route.final must name an existing outbound/endpoint.
    (
        "route final dangling",
        r#"{"outbounds":[{"type":"direct","tag":"d"}],"route":{"final":"nope"}}"#,
        false,
    ),
    (
        "route final ok",
        r#"{"outbounds":[{"type":"direct","tag":"d"}],"route":{"final":"d"}}"#,
        true,
    ),
    // dns.final must name an existing server.
    (
        "dns final dangling",
        r#"{"dns":{"servers":[{"type":"local","tag":"l"}],"final":"nope"}}"#,
        false,
    ),
    (
        "dns rule dangling server",
        r#"{"dns":{"servers":[{"type":"local","tag":"l"}],
            "rules":[{"domain":"x.test","server":"nope"}],"final":"l"}}"#,
        false,
    ),
    // Selector default must be a member.
    (
        "selector default not member",
        r#"{"outbounds":[{"type":"direct","tag":"d"},
            {"type":"selector","tag":"s","outbounds":["d"],"default":"nope"}]}"#,
        false,
    ),
    // Rule outbound reference must exist.
    (
        "rule outbound dangling",
        r#"{"outbounds":[{"type":"direct","tag":"d"}],
            "route":{"rules":[{"domain":"x.test","outbound":"nope"}]}}"#,
        false,
    ),
    // Unknown rule-set reference errors (rule_item_rule_set).
    (
        "rule-set dangling",
        r#"{"outbounds":[{"type":"direct","tag":"d"}],
            "route":{"rules":[{"rule_set":"nope","outbound":"d"}]}}"#,
        false,
    ),
    // Comments are accepted in config JSON (badjson).
    (
        "comments",
        "{\n// comment\n\"log\":{\"level\":\"info\"}}",
        true,
    ),
    // Trailing garbage is not.
    ("trailing garbage", "{} garbage", false),
];

#[test]
fn difftest_config_accept_reject() {
    for (name, config, accepts) in CONFIG_CASES {
        let result = option::parse(config);
        assert_eq!(
            result.is_ok(),
            *accepts,
            "config case {name:?}: official accepts={accepts}, got {:?}",
            result.map(|_| ()).map_err(|e| e.to_string())
        );
    }
}

// ---------- route decisions ----------

fn route_engine(rules: &str, final_tag: &str) -> std::sync::Arc<Engine> {
    let json = format!(
        r#"{{
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"block","tag":"block"}},
            {{"type":"selector","tag":"sel","outbounds":["direct","block"],"default":"direct"}}
          ],
          "route": {{"rules": {rules}, "final": "{final_tag}"}}
        }}"#
    );
    Engine::new(option::parse(&json).unwrap())
}

fn target(host: &str, port: u16, network: &str) -> common::Target {
    common::Target {
        host: host.into(),
        port,
        network: network.into(),
        inbound: "in".into(),
        meta: Default::default(),
    }
}

fn decided(engine: &Engine, host: &str, port: u16, network: &str) -> RouteDecision {
    engine.route_decision(&target(host, port, network)).unwrap()
}

#[test]
fn difftest_route_first_match_and_final() {
    // route.go matchRule: rules in order, first terminal wins;
    // no match falls to route.final.
    let engine = route_engine(
        r#"[
          {"domain_suffix":"example.com","outbound":"block"},
          {"domain":"www.example.com","outbound":"direct"}
        ]"#,
        "sel",
    );
    assert_eq!(
        decided(&engine, "www.example.com", 443, "tcp"),
        RouteDecision::Outbound("block".into()),
        "earlier suffix rule wins over later exact rule"
    );
    // route.final is the selector; route_decision resolves
    // groups to the selected leaf.
    assert_eq!(
        decided(&engine, "other.org", 443, "tcp"),
        RouteDecision::Outbound("direct".into())
    );
    // domain_suffix matches the bare domain too.
    assert_eq!(
        decided(&engine, "example.com", 443, "tcp"),
        RouteDecision::Outbound("block".into())
    );
    // ...but not a merely-ending string.
    assert_eq!(
        decided(&engine, "notexample.com", 443, "tcp"),
        RouteDecision::Outbound("direct".into())
    );
}

#[test]
fn difftest_route_conditions() {
    let engine = route_engine(
        r#"[
          {"ip_cidr":"10.0.0.0/8","outbound":"block"},
          {"port":53,"network":"udp","action":"hijack-dns"},
          {"domain_keyword":"ads","action":"reject"},
          {"type":"logical","mode":"and","rules":[
             {"domain_suffix":"corp.test"},{"port_range":"8000:9000"}
          ],"outbound":"block"},
          {"type":"logical","mode":"or","rules":[
             {"domain":"a.test"},{"domain":"b.test"}
          ],"invert":true,"outbound":"block"}
        ]"#,
        "direct",
    );
    assert_eq!(
        decided(&engine, "10.1.2.3", 443, "tcp"),
        RouteDecision::Outbound("block".into())
    );
    assert_eq!(
        decided(&engine, "192.168.1.1", 53, "udp"),
        RouteDecision::HijackDns
    );
    // Same port over TCP: network condition fails, falls on.
    assert_eq!(
        decided(&engine, "192.168.1.1", 53, "tcp"),
        RouteDecision::Outbound("block".into()),
        "inverted logical-or catches everything else"
    );
    assert!(decided(&engine, "x.ads.test", 443, "tcp").is_reject());
    assert_eq!(
        decided(&engine, "svc.corp.test", 8080, "tcp"),
        RouteDecision::Outbound("block".into()),
        "logical and: suffix + port range"
    );
    assert_eq!(
        decided(&engine, "a.test", 443, "tcp"),
        RouteDecision::Outbound("direct".into()),
        "inverted or does not match a.test, final applies"
    );
}

#[test]
fn difftest_route_default_outbound() {
    // No route.final: first outbound is the default
    // (adapter/outbound/manager.go Initialize).
    let json = r#"{"outbounds":[
        {"type":"block","tag":"first"},
        {"type":"direct","tag":"second"}
    ]}"#;
    let engine = Engine::new(option::parse(json).unwrap());
    assert_eq!(
        decided(&engine, "example.com", 443, "tcp"),
        RouteDecision::Outbound("first".into())
    );
    // No outbounds at all: implicit direct.
    let engine = Engine::new(option::parse("{}").unwrap());
    assert_eq!(
        decided(&engine, "example.com", 443, "tcp"),
        RouteDecision::Outbound("direct".into())
    );
}

// ---------- DNS server selection ----------

#[tokio::test]
async fn difftest_dns_server_selection() {
    // dns/router.go: rules in order pick the server, final is
    // the fallback. Two hosts servers answer the same name
    // differently so the selected server is observable.
    let json = r#"{
      "dns": {
        "servers": [
          {"type":"hosts","tag":"a","predefined":{"x.test":["192.0.2.1"],"host.b.test":["192.0.2.1"]}},
          {"type":"hosts","tag":"b","predefined":{"x.test":["192.0.2.2"],"host.b.test":["192.0.2.2"]}}
        ],
        "rules": [
          {"domain_suffix":"b.test","server":"b"},
          {"query_type":["AAAA"],"server":"b"},
          {"domain":"reject.test","action":"reject"}
        ],
        "final": "a"
      },
      "outbounds": [{"type":"direct","tag":"direct"}]
    }"#;
    let engine = Engine::new(option::parse(json).unwrap());
    let answer_ip = |resp: &Message| resp.answers.first().and_then(|r| r.ip());

    // No rule matches x.test A: final server a.
    let resp = engine
        .dns_exchange(&Message::query(1, "x.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.1".parse().unwrap()));

    // Suffix rule selects b for host.b.test.
    let resp = engine
        .dns_exchange(&Message::query(4, "host.b.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(answer_ip(&resp), Some("192.0.2.2".parse().unwrap()));

    // AAAA selects b by query_type: b has no AAAA predefined,
    // so the answer carries no A record from final server a.
    let resp = engine
        .dns_exchange(&Message::query(2, "x.test", TYPE_AAAA), "in")
        .await
        .unwrap();
    assert!(
        resp.answers
            .iter()
            .all(|r| r.ip().is_none_or(|ip| ip.is_ipv6())),
        "AAAA must not be answered by final server a's A record: {:?}",
        resp.answers
    );

    // Reject action: REFUSED (rcode 5).
    let resp = engine
        .dns_exchange(&Message::query(3, "reject.test", TYPE_A), "in")
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 5);
}
