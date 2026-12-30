//! reF1nd common/dialer/{dialer,default}.go: check the constructor,
//! keeping platform-neutral decoding and the detour constructor separate.
use engine::Engine;
use serde_json::{json, Value};

fn construction_error(outbounds: Value) -> Option<String> {
    let input = json!({ "outbounds": outbounds }).to_string();
    Engine::new(option::parse(&input).unwrap()).construction_error()
}

#[test]
fn nonzero_mark_requires_a_supported_default_dialer() {
    let error = construction_error(json!([
        {"type":"socks","tag":"s","server":"127.0.0.1","server_port":17890,"routing_mark":9},
        {"type":"direct","tag":"d","routing_mark":"0x9"},
        {"type":"http","tag":"h","server":"127.0.0.1","server_port":17891,"routing_mark":4294967295u32}
    ]));
    if cfg!(any(target_os = "linux", target_os = "android")) {
        assert_eq!(error, None);
    } else {
        let error = error.expect("nonzero routing marks must fail before dialing");
        for index in 0..3 {
            assert!(error.contains(&format!("outbound[{index}]")), "{error}");
        }
        assert_eq!(
            error
                .matches("`routing_mark` is only supported on Linux")
                .count(),
            3,
            "{error}"
        );
    }
}

#[test]
fn zero_and_detoured_marks_do_not_select_a_marked_default_dialer() {
    let error = construction_error(json!([
        {"type":"direct","tag":"d","routing_mark":0},
        {"type":"socks","tag":"s","server":"127.0.0.1","server_port":17890,"routing_mark":"0x9","detour":"d"},
        {"type":"http","tag":"h","server":"127.0.0.1","server_port":17891,"routing_mark":9,"detour":"s"}
    ]));
    assert_eq!(error, None);
}
