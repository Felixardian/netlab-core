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
