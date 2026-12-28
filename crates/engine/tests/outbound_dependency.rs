//! beta.6 adapter/outbound/manager.go rejects declared cycles in
//! Initialize, before a listener, group selection or endpoint dial.
use engine::Engine;
use serde_json::{json, Value};

fn http(tag: &str, detour: impl Into<Value>) -> Value {
    json!({
        "type":"http", "tag":tag, "server":"127.0.0.1", "server_port":12345,
        "version":1, "detour":detour.into()
    })
}

fn group(tag: &str, members: &[&str]) -> Value {
    json!({"type":"selector", "tag":tag, "outbounds":members})
}

fn construct(config: Value) -> std::sync::Arc<Engine> {
    let input = config.to_string();
    option::check_fragment(&input).unwrap();
    Engine::new(option::parse(&input).unwrap())
}

fn rejected(nodes: Vec<Value>, path: &str) {
    let engine = construct(json!({"outbounds":nodes}));
    let error = format!("circular outbound dependency: {path}");
    assert_eq!(engine.construction_error().as_deref(), Some(error.as_str()));
    assert_eq!(engine.construction_error().as_deref(), Some(error.as_str()));
}

#[test]
fn self_and_object_reference() {
    rejected(vec![http("a", "a")], "a -> a");
    rejected(vec![http("a", json!({"tag":"a"}))], "a -> a");
}

#[test]
fn pair_and_three_hop_cycle() {
    rejected(vec![http("a", "b"), http("b", "a")], "a -> b -> a");
    rejected(
        vec![http("a", "b"), http("b", "c"), http("c", "a")],
        "a -> b -> c -> a",
    );
}

#[test]
fn selected_and_dormant_selector_members() {
    for members in [["a", "b"], ["b", "a"]] {
        let mut g = group("g", &members);
        g["default"] = json!(members[0]);
        rejected(
            vec![http("a", "g"), http("b", Value::Null), g],
            "a -> g -> a",
        );
    }
}

#[test]
fn selector_self_keeps_prefix_and_reports_first_blocked_member() {
    rejected(vec![http("a", "g"), group("g", &["g"])], "a -> g -> g");
    rejected(
        vec![
            group("g", &["ok", "b", "a"]),
            http("a", "a"),
            http("b", "b"),
            http("ok", Value::Null),
        ],
        "g -> b -> b",
    );
}

#[test]
fn disconnected_and_nested_groups() {
    rejected(
        vec![
            http("ok", Value::Null),
            group("x", &["y"]),
            group("y", &["x"]),
        ],
        "x -> y -> x",
    );
    rejected(
        vec![
            group("g", &["ok", "u"]),
            http("ok", Value::Null),
            json!({"type":"urltest","tag":"u","outbounds":[{"tag":"g"}],"url":"http://127.0.0.1:1/"}),
        ],
        "g -> u -> g",
    );
}

#[test]
fn endpoint_and_group_share_the_static_namespace() {
    for (next, path) in [("g", "g -> a -> g"), ("a", "g -> a -> a")] {
        let engine = construct(json!({
            "outbounds":[group("g",&["ok","a"]),http("ok",Value::Null)],
            "endpoints":[{"type":"masque-client","tag":"a","version":1,"server":"127.0.0.1",
                "server_port":12345,"detour":next,"on_demand":true}]
        }));
        assert_eq!(
            engine.construction_error(),
            Some(format!("circular outbound dependency: {path}"))
        );
    }
}

#[test]
fn shared_leaf_forward_references_and_long_acyclic_chain() {
    let mut nodes = vec![
        group("g", &["left", "right"]),
        http("left", "0"),
        http("right", "0"),
    ];
    for i in 0..1024 {
        nodes.push(http(&i.to_string(), (i + 1).to_string()));
    }
    nodes.push(http("1024", Value::Null));
    assert_eq!(
        construct(json!({"outbounds":nodes})).construction_error(),
        None
    );
}

#[test]
fn dynamic_provider_references_are_not_static_dependencies() {
    let engine = construct(json!({
        "providers":[{"type":"inline","tag":"p","outbounds":[http("node",Value::Null)]}],
        "outbounds":[http("first","p/node"),{"type":"selector","tag":"g","providers":["p"]}]
    }));
    assert_eq!(engine.construction_error(), None);
}

#[test]
fn tailscale_dialer_and_derived_exit_are_not_group_members_of_the_base() {
    let engine = construct(json!({
        "outbounds":[{"type":"selector","tag":"g","outbounds":[{"tag":"ts","exit_node":"lab"}]}],
        "endpoints":[{"type":"tailscale","tag":"ts","detour":"g"}]
    }));
    assert_eq!(engine.construction_error(), None);
}

#[tokio::test]
async fn startup_and_same_engine_retry_fail_before_binding() {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let engine = construct(json!({
        "inbounds":[{"type":"direct","tag":"in","network":"tcp","listen":"127.0.0.1",
            "listen_port":reserved.local_addr().unwrap().port(),"override_address":"127.0.0.1","override_port":12345}],
        "outbounds":[http("a","g"),group("g",&["ok","a"]),http("ok",Value::Null)]
    }));
    for _ in 0..2 {
        let err = engine.start_inbounds().await.unwrap_err();
        assert_eq!(err.to_string(), "circular outbound dependency: a -> g -> a");
    }
}

#[test]
fn d03_direct_rejects_before_reference_binding_and_sorting() {
    let error = "initialize outbound[1]: `detour` is not supported in direct context";
    for detour in [
        json!("p"),
        json!("g"),
        json!("d"),
        json!("missing"),
        json!(" "),
        json!({"tag":"p"}),
        json!({"tag":"p","x":"a"}),
    ] {
        // 'p' is selected. Even an unused direct must be constructed.
        let engine = construct(json!({"outbounds":[
            group("g", &["p", "d"]),
            {"type":"direct","tag":"d","detour":detour},
            http("p", Value::Null)
        ]}));
        assert_eq!(engine.construction_error().as_deref(), Some(error));
        assert_eq!(engine.construction_error().as_deref(), Some(error));
    }
}

#[test]
fn d03_direct_target_and_empty_reference_boundaries() {
    for config in [
        json!({}),
        json!({"outbounds":[{"type":"direct","tag":"d","detour":null}]}),
        json!({"outbounds":[group("g", &["d"]),{"type":"direct","tag":"d"}]}),
        json!({"outbounds":[http("p","d"),{"type":"direct","tag":"d"}]}),
        json!({"outbounds":[http("p","d"),{"type":"direct","tag":"d","connect_timeout":"4s"}]}),
    ] {
        assert_eq!(construct(config).construction_error(), None);
    }
    // Nonempty unknown references must still fail binding. Direct's
    // nonempty case is a constructor error, covered above.
    for node in [
        http("p", "missing"),
        http("p", " "),
        http("p", json!({"tag":"missing"})),
        json!({"type":"socks","server":"127.0.0.1","server_port":1080,"detour":"missing"}),
    ] {
        let input = json!({"outbounds":[node]}).to_string();
        option::check_fragment(&input).unwrap();
        assert!(option::parse(&input)
            .err()
            .unwrap()
            .to_string()
            .contains("detour references unknown outbound"));
    }
    let malformed = json!({"outbounds":[{"type":"direct","detour":{"tag":""}}]});
    assert!(option::check_fragment(&malformed.to_string()).is_err());
}

#[test]
fn d13_empty_string_has_no_detour_dependency() {
    for mut node in [
        json!({"type":"direct","tag":"d","detour":""}),
        http("p", ""),
        json!({"type":"socks","tag":"s","server":"127.0.0.1","server_port":1080,"detour":""}),
        json!({"type":"shadowsocks","tag":"ss","method":"none","server":"127.0.0.1","server_port":12345,"detour":""}),
    ] {
        let empty = node.clone();
        node["detour"] = Value::Null;
        let null = node.clone();
        node.as_object_mut().unwrap().remove("detour");
        for variant in [empty, null, node.clone()] {
            let input = json!({"outbounds":[variant]}).to_string();
            option::check_fragment(&input).unwrap();
            let options = option::parse(&input).unwrap();
            assert_eq!(option::outbound_detour(&options.outbounds[0].kind), None);
            assert_eq!(Engine::new(options).construction_error(), None);
        }
        node["detour"] = json!({"tag":""});
        let input = json!({"outbounds":[node]}).to_string();
        assert!(option::check_fragment(&input)
            .unwrap_err()
            .to_string()
            .contains("missing outbound reference tag"));
        assert!(option::parse(&input)
            .err()
            .unwrap()
            .to_string()
            .contains("missing outbound reference tag"));
    }
}

#[tokio::test]
async fn d03_startup_rejects_before_bind_on_each_attempt() {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let engine = construct(json!({
        "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":reserved.local_addr().unwrap().port()}],
        "outbounds":[{"type":"direct","detour":"p"},http("p",Value::Null)]
    }));
    for _ in 0..2 {
        let err = engine.start_inbounds().await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "initialize outbound[0]: `detour` is not supported in direct context"
        );
    }
}

fn d04_target(network: &str) -> common::Target {
    common::Target {
        host: "127.0.0.1".into(),
        port: 8080,
        network: network.into(),
        inbound: "test".into(),
        meta: Default::default(),
    }
}

const EMPTY_DIRECT: &str = "detour to an empty direct outbound makes no sense";

#[tokio::test]
async fn d04_detour_fails_only_on_dial_before_proxy_contact() {
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for reference in [json!("d"), json!({"tag":"d"})] {
        let mut outbound = http("p", reference);
        outbound["server_port"] = json!(proxy.local_addr().unwrap().port());
        let engine = construct(json!({"outbounds":[outbound,{"type":"direct","tag":"d"}]}));
        assert_eq!(engine.construction_error(), None);
        let _running = engine.start_inbounds().await.unwrap();
        let target = d04_target("tcp");
        for _ in 0..2 {
            tokio::select! {
                result = engine.dial_via("p", &target) => {
                    assert_eq!(result.err().unwrap().to_string(), EMPTY_DIRECT);
                }
                _ = proxy.accept() => panic!("empty direct reached the proxy"),
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => panic!("dial stalled"),
            }
        }
    }
}

#[tokio::test]
async fn d04_packet_detour_checks_the_named_target() {
    let target = d04_target("udp");
    for (tag, direct, reject) in [
        ("d", json!({"type":"direct","tag":"d"}), true),
        ("d", json!({"type":"direct","tag":"d","detour":""}), true),
        ("g", json!({"type":"direct","tag":"d"}), false),
        (
            "d",
            json!({"type":"direct","tag":"d","connect_timeout":"0s"}),
            true,
        ),
        (
            "d",
            json!({"type":"direct","tag":"d","udp_fragment":false}),
            false,
        ),
        (
            "d",
            json!({"type":"direct","tag":"d","connect_timeout":"4s"}),
            false,
        ),
    ] {
        let engine = construct(json!({"outbounds":[
            {"type":"shadowsocks","tag":"p","method":"none","server":"127.0.0.1",
             "server_port":12345,"detour":tag},
            group("g", &["d"]), direct
        ]}));
        assert_eq!(engine.construction_error(), None);
        let result = engine.listen_packet_via("p", &target).await;
        if reject {
            assert_eq!(result.err().unwrap().to_string(), EMPTY_DIRECT);
        } else {
            result.unwrap();
        }
    }
}

#[tokio::test]
async fn d09_static_lookup_preserves_order_and_first_match() {
    for n in [127, 128, 129, 512] {
        let entries = (0..n)
            .rev()
            .map(|i| {
                let kind = if i % 2 == 0 { "direct" } else { "block" };
                format!(r#"{{"type":"{kind}","tag":"组-{i}"}}"#)
            })
            .collect::<Vec<_>>()
            .join(",");
        let json = format!(r#"{{"outbounds":[{entries}]}}"#);
        let mut options = ::option::parse(&json).unwrap();
        let engine = ::engine::Engine::new(options.clone());
        for (i, node) in options.outbounds.iter().enumerate() {
            assert_eq!(engine.options().outbounds[i].tag, node.tag);
            assert_eq!(
                engine.kind_clone(&node.tag).unwrap().type_name(),
                node.type_name()
            );
        }
        for absent in ["", "组-1a", "组-9999", "zzz"] {
            assert!(engine.kind_clone(absent).is_none());
        }

        // Engine::new may also receive unvalidated programmatic options.
        // Use a non-head collision so this exercises the lower bound.
        options.outbounds[6].tag = options.outbounds[3].tag.clone();
        let first = &options.outbounds[3];
        let duplicate = ::engine::Engine::new(options.clone());
        assert_eq!(
            duplicate.kind_clone(&first.tag).unwrap().type_name(),
            first.type_name()
        );
    }
}
