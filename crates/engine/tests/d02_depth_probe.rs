//! D02 synthetic depth probe. The cases end in `block`, so no
//! network or fixture credentials are used. Raw timings are
//! written when `D02_RAW` is set.

use engine::Engine;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

fn config(depth: usize, route_final: bool) -> String {
    let mut outbounds = vec![json!({"type":"block", "tag":"leaf"})];
    for index in (0..depth).rev() {
        let next = if index + 1 == depth {
            "leaf".to_string()
        } else {
            format!("s{}", index + 1)
        };
        outbounds.push(json!({
            "type":"selector", "tag":format!("s{index}"), "outbounds":[next]
        }));
    }
    let mut value = json!({"outbounds":outbounds});
    if route_final {
        value["route"] = json!({"final":"s0"});
    }
    value.to_string()
}

fn detour_config(depth: usize) -> String {
    let mut outbounds = vec![json!({"type":"block", "tag":"leaf"})];
    for index in (0..depth).rev() {
        let next = if index + 1 == depth {
            "leaf".to_string()
        } else {
            format!("d{}", index + 1)
        };
        // D03: direct cannot own a detour. This credential-free method
        // follows the TCP and UDP detour paths without reaching a socket.
        outbounds.push(json!({
            "type":"shadowsocks", "method":"none", "server":"127.0.0.1",
            "server_port":9, "tag":format!("d{index}"), "detour":next
        }));
    }
    json!({"outbounds":outbounds}).to_string()
}

fn cycle_config(unselected: bool) -> String {
    let mut value = if unselected {
        json!({
            "outbounds":[
                {"type":"selector","tag":"root","outbounds":["leaf","a"]},
                {"type":"selector","tag":"a","outbounds":["b"]},
                {"type":"selector","tag":"b","outbounds":["a"]},
                {"type":"block","tag":"leaf"}
            ]
        })
    } else {
        json!({
            "outbounds":[
                {"type":"selector","tag":"a","outbounds":["b"]},
                {"type":"selector","tag":"b","outbounds":["a"]}
            ]
        })
    };
    value["route"] = json!({"final": if unselected {"root"} else {"a"}});
    value.to_string()
}

fn make_engine(input: &str) -> Arc<Engine> {
    option::check_fragment(input).unwrap();
    let engine = Engine::new(option::parse(input).unwrap());
    assert!(
        engine.construction_error().is_none()
            || engine
                .construction_error()
                .unwrap()
                .contains("circular outbound dependency")
    );
    engine
}

fn target(network: &str) -> common::Target {
    common::Target {
        host: "127.0.0.1".to_string(),
        port: 9,
        network: network.to_string(),
        inbound: String::new(),
        meta: Default::default(),
    }
}

fn raw_writer() -> Option<std::fs::File> {
    let path = std::env::var_os("D02_RAW")?;
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .unwrap();
    writeln!(file, "case,depth,iteration,elapsed_ns,outcome").unwrap();
    Some(file)
}

fn outcome(error: Option<String>) -> String {
    error
        .unwrap_or_else(|| "ok".to_string())
        .replace(['\n', '\r', ','], " ")
}

#[test]
fn d02_synthetic_depth_probe() {
    // Retain the original timing harness. The independent 96-hop case
    // below runs with the default libtest stack even in debug mode.
    if cfg!(debug_assertions) {
        std::thread::Builder::new()
            .name("d02-debug-probe".into())
            .stack_size(32 * 1024 * 1024)
            .spawn(run_probe)
            .unwrap()
            .join()
            .unwrap();
    } else {
        run_probe();
    }
}

#[tokio::main(flavor = "current_thread")]
async fn run_probe() {
    let mut raw = raw_writer();
    let write = |raw: &mut Option<std::fs::File>,
                 case: &str,
                 depth: usize,
                 i: usize,
                 elapsed: u128,
                 result: String| {
        let expected = match case {
            "stream" | "packet" => "blocked by block outbound",
            "selector" | "low_stack_positive" => "ok",
            "ring_selected" => "circular outbound dependency: a -> b -> a",
            "ring_unselected" => "circular outbound dependency: root -> a -> b -> a",
            _ => unreachable!(),
        };
        // Each protocol hop adds an exact context prefix to the leaf error.
        // Verify the entire path as well as the original terminal diagnostic.
        let mut result = result.as_str();
        if matches!(case, "stream" | "packet") {
            for hop in 1..=depth {
                let next = if hop == depth {
                    "leaf".to_string()
                } else {
                    format!("d{hop}")
                };
                result = result
                    .strip_prefix(&format!("detour {next} -> 127.0.0.1:9: "))
                    .unwrap_or_else(|| panic!("{case} depth {depth} hop {hop}: {result}"));
            }
        }
        assert_eq!(result, expected, "{case} depth {depth} sample {i}");
        if let Some(file) = raw.as_mut() {
            writeln!(file, "{case},{depth},{i},{elapsed},{result}").unwrap();
        }
    };

    for (case, network, call_kind) in [("stream", "tcp", 0u8), ("packet", "udp", 1u8)] {
        for depth in [16usize, 17, 18, 32, 33, 34, 65] {
            let engine = make_engine(&detour_config(depth));
            assert!(engine.construction_error().is_none());
            for iteration in 0..9 {
                let started = Instant::now();
                let result = match call_kind {
                    0 => engine.dial_via("d0", &target(network)).await.map(|_| ()),
                    _ => engine
                        .listen_packet_via("d0", &target(network))
                        .await
                        .map(|_| ()),
                };
                write(
                    &mut raw,
                    case,
                    depth,
                    iteration + 1,
                    started.elapsed().as_nanos(),
                    outcome(result.err().map(|e| e.to_string())),
                );
            }
        }
    }

    for depth in [16usize, 17, 18, 32, 33, 34, 65] {
        let engine = make_engine(&config(depth, true));
        assert!(engine.construction_error().is_none());
        for iteration in 0..9 {
            let started = Instant::now();
            let result = engine.route_decision(&target("tcp"));
            let elapsed = started.elapsed().as_nanos();
            if let Ok(decision) = &result {
                assert_eq!(*decision, adapter::RouteDecision::Outbound("leaf".into()));
            }
            write(
                &mut raw,
                "selector",
                depth,
                iteration + 1,
                elapsed,
                outcome(result.err().map(|e| e.to_string())),
            );
        }
    }

    for (case, unselected) in [("ring_selected", false), ("ring_unselected", true)] {
        let engine = make_engine(&cycle_config(unselected));
        for iteration in 0..9 {
            let started = Instant::now();
            let result = engine.construction_error();
            write(
                &mut raw,
                case,
                0,
                iteration + 1,
                started.elapsed().as_nanos(),
                outcome(result),
            );
        }
    }

    let engine = make_engine(&config(33, true));
    for trial in 1..=9 {
        let low_stack = std::thread::Builder::new()
            .name("d02-low-stack".to_string())
            .stack_size(64 * 1024)
            .spawn({
                let engine = engine.clone();
                move || {
                    let started = Instant::now();
                    let result = engine.route_decision(&target("tcp")).map(|_| ());
                    (
                        started.elapsed().as_nanos(),
                        outcome(result.err().map(|e| e.to_string())),
                    )
                }
            })
            .unwrap()
            .join()
            .unwrap();
        write(
            &mut raw,
            "low_stack_positive",
            33,
            trial,
            low_stack.0,
            low_stack.1,
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn batch112_deep_detour_default_stack() {
    let engine = make_engine(&detour_config(96));
    for network in ["tcp", "udp"] {
        let error = if network == "tcp" {
            engine.dial_via("d0", &target(network)).await.err()
        } else {
            engine.listen_packet_via("d0", &target(network)).await.err()
        }
        .expect("must reach block")
        .to_string();
        assert!(error.ends_with("blocked by block outbound"), "{error}");
        assert_eq!(error.matches("detour ").count(), 96);
    }
}

#[tokio::test]
async fn batch112_selected_failure_does_not_try_siblings() {
    let input =
        json!({"outbounds":[{"type":"selector","tag":"choose","outbounds":["deny","other"]},
        {"type":"block","tag":"deny"},{"type":"direct","tag":"other"}],"route":{"final":"choose"}})
        .to_string();
    let e = make_engine(&input);
    let mut tcp = target("tcp");
    tcp.meta.destination_ips = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    assert_eq!(
        e.dial(&tcp).await.err().unwrap().to_string(),
        "blocked by block outbound"
    );
    tcp.network = "udp".into();
    assert_eq!(
        e.listen_packet(&tcp).await.err().unwrap().to_string(),
        "blocked by block outbound"
    );
}
