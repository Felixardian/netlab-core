//! Synthetic beta.6 decoder regressions. No config file or runtime backend.
use crate::*;
use serde_json::{json, Value};

fn reject(value: Value, key: &str) {
    let raw = value.to_string();
    let errors = [
        check_fragment(&raw).unwrap_err(),
        parse(&raw).unwrap_err(),
        parse_merged(&value).unwrap_err(),
    ];
    for err in errors {
        assert!(err.to_string().contains(key), "expected {key}, got {err}");
    }
}

#[test]
fn disabled_sections_and_metadata_still_decode() {
    reject(json!({"$schema":42}), "$schema");
    for key in ["output", "timestamp", "level"] {
        reject(json!({"log":{"disabled":true, key:7}}), key);
    }
    parse(r#"{"log":{"disabled":true,"level":"ignored"},"$schema":null}"#).unwrap();
    reject(json!({"dns":{"fakeip":null}}), "legacy DNS");
    reject(
        json!({"experimental":{"v2ray_api":{"stats":{"users":"sample"}}}}),
        "users",
    );
    let err = parse(r#"{"log":{"disabled":true,"level":7},"$schema":{},"extra":0}"#)
        .unwrap_err()
        .to_string();
    for key in ["level", "$schema", "extra"] {
        assert!(err.contains(key), "{err}");
    }
}

#[test]
fn http_version_fields_are_selected_by_presence() {
    for side in ["inbounds", "outbounds", "http_clients"] {
        for (version, field, value) in [
            (1, "idle_timeout", json!("0s")),
            (2, "initial_packet_size", json!(0)),
            (2, "disable_path_mtu_discovery", json!(false)),
            (2, "initial_packet_size", Value::Null),
            (2, "probe_extra", json!(false)),
        ] {
            let mut object = json!({"tag":"sample","version":version,field:value});
            if side != "http_clients" {
                object["type"] = json!("http");
            }
            if side == "outbounds" {
                object["server"] = json!("192.0.2.1");
                object["server_port"] = json!(443);
            }
            reject(json!({side:[object]}), field);
        }
    }
    let options =
        parse(r#"{"inbounds":[{"type":"http","version":null,"max_concurrent_streams":3}]}"#)
            .unwrap();
    let InboundKind::Http { versions, quic, .. } = &options.inbounds[0].kind else {
        panic!()
    };
    assert_eq!(versions, &[1, 2]);
    assert_eq!(quic.max_concurrent_streams, 3);
    parse(r#"{"inbounds":[{"type":"http","version":[1,3],"tls":{"enabled":true},"initial_packet_size":1200}]}"#).unwrap();
    reject(
        json!({"http_clients":[{"tag":"x","connection_rotation_interval":42}]}),
        "connection_rotation_interval",
    );
    reject(
        json!({"outbounds":[{"type":"http","server":"192.0.2.1","server_port":443,"tls":{"probe_extra":false}}]}),
        "probe_extra",
    );
}

#[test]
fn custom_scalars_do_not_inherit_plain_null_semantics() {
    for value in [
        json!(""),
        Value::Null,
        json!(0),
        json!("3w"),
        json!("1e2s"),
        json!("9223372036854775808ns"),
    ] {
        reject(json!({"dns":{"timeout":value}}), "timeout");
    }
    for key in ["routing_mark", "sniff_timeout", "tcp_keep_alive"] {
        reject(json!({"inbounds":[{"type":"socks",key:Value::Null}]}), key);
    }
    parse(r#"{"inbounds":[{"type":"socks","udp_timeout":null,"users":null,"listen_port":null}]}"#)
        .unwrap();
    reject(
        json!({"route":{"default_mark":Value::Null}}),
        "default_mark",
    );
    assert_eq!(
        parse(r#"{"route":{"default_mark":"0x0"}}"#)
            .unwrap()
            .route
            .default_mark,
        0
    );
    reject(
        json!({"dns":{"servers":[{"type":"local","domain_resolver":{"server":false}}]}}),
        "server",
    );
    reject(
        json!({"outbounds":[{"type":"direct","network_strategy":""}]}),
        "network strategy",
    );
}

#[test]
fn duration_boundaries_and_sign_are_exact() {
    use crate::wire::duration_nanos;
    assert_eq!(
        duration_nanos("9223372036854775807ns"),
        Some((false, i64::MAX as u64))
    );
    assert_eq!(
        duration_nanos("-9223372036854775808ns"),
        Some((true, 1_u64 << 63))
    );
    assert_eq!(
        duration_nanos("9223372036.854775807s"),
        Some((false, i64::MAX as u64))
    );
    assert_eq!(
        duration_nanos("1d1h.5ms2µs3μs"),
        Some((false, 90_000_000_505_000))
    );
    assert_eq!(duration_nanos("+0"), Some((false, 0)));
    for duration in ["0.99ns", "-0.99ns", "0.75ns0.75ns"] {
        assert_eq!(duration_nanos(duration).unwrap().1, 0);
        parse_merged(&json!({"http_clients":[{"tag":"sample","version":1,"connection_rotation_interval":duration}]})).unwrap();
        parse_merged(&json!({"inbounds":[{"type":"socks","sniff_timeout":duration}]})).unwrap();
    }
    for duration in ["1ns", "-1ns", "0.999999999999999999999ns"] {
        assert_eq!(duration_nanos(duration).unwrap().1, 1);
        reject(
            json!({"http_clients":[{"tag":"sample","version":1,"connection_rotation_interval":duration}]}),
            "connection_rotation_interval",
        );
    }
    for bad in [
        "",
        " ",
        "0.1",
        "1w",
        "1y",
        "1h-1m",
        "1..2s",
        "9223372036.854775808s",
        "-9223372036854775809ns",
        "18446744073709551616h",
    ] {
        assert_eq!(duration_nanos(bad), None, "{bad}");
    }
}

#[test]
fn service_defaults_use_decoded_zero_and_flat_http_options() {
    for value in [Value::Null, json!(0)] {
        let input = json!({"services":[{"type":"resolved","listen_port":value},{"type":"usbip-server","listen_port":value}]});
        let o = parse_merged(&input).unwrap();
        let listener = o.services[0].listen.as_ref().unwrap();
        assert_eq!(listener.listen.as_deref(), Some("127.0.0.53"));
        assert_eq!(listener.listen_port, 53);
        assert_eq!(o.services[1].listen.as_ref().unwrap().listen_port, 3240);
    }
    for value in [Value::Null, json!(0), json!(1234)] {
        let opts = parse_merged(
            &json!({"services":[{"type":"derp","stun":{"enabled":true,"listen_port":value}}]}),
        )
        .unwrap();
        let stun = opts.services[0].stun_listen.as_ref().unwrap();
        assert_eq!(
            stun.listen_port,
            if value == json!(1234) { 1234 } else { 3478 }
        );
    }
    let o=parse(r#"{"services":[{"type":"derp","verify_client_url":[{"url":"https://example.invalid/","version":2}]}]}"#).unwrap();
    let Some(HttpClientRef::Inline(c)) = &o.services[0].verify_client_url[0].http_client else {
        panic!()
    };
    assert_eq!(c.version, 2);
    reject(
        json!({"services":[{"type":"derp","verify_client_url":[{"version":false}]}]}),
        "version",
    );
}

#[test]
fn nested_checks_and_source_rule_sets_do_not_drop_type_errors() {
    reject(
        json!({"inbounds":[{"type":"tun","address":["192.0.2.1/30"],"platform":{"http_proxy":{"probe_extra":true}}}]}),
        "probe_extra",
    );
    reject(
        json!({"inbounds":[{"type":"mixed","users":[{"probe_extra":true}]}]}),
        "probe_extra",
    );
    for (key, value) in [
        ("reality", json!({"handshake":{"probe_extra":true}})),
        ("acme", json!({"email":false})),
        ("ech", json!({"pq_signature_schemes_enabled":1})),
    ] {
        let doc = json!({"inbounds":[{"type":"mixed","tls":{key:value}}]});
        reject(
            doc,
            match key {
                "reality" => "probe_extra",
                "acme" => "email",
                _ => "pq_signature",
            },
        );
    }
    for (key, value) in [
        ("probe_extra", json!(true)),
        ("version", json!(256)),
        ("enabled", json!(1)),
    ] {
        reject(
            json!({"outbounds":[{"type":"socks","server":"192.0.2.1","server_port":443,"udp_over_tcp":{key:value}}]}),
            key,
        );
    }
    assert!(parse_headless_rule(&json!({"domain":false})).is_err());
    assert!(parse_plain_rule_set(
        br#"{"version":5,"rules":[{"domain":"example.invalid","invert":2}]}"#
    )
    .is_err());
    parse_plain_rule_set(br#"{"version":5,"rules":[{"domain":"example.invalid"}]}"#).unwrap();
    reject(
        json!({"route":{"rule_set":[{"tag":"sample","path":"unused.json"}]}}),
        "path",
    );
}

#[test]
fn duplicate_tags_fail_without_resolving_external_references() {
    reject(
        json!({"inbounds":[{"type":"socks"},{"type":"socks","tag":"0"}]}),
        "duplicate inbound",
    );
    reject(
        json!({"outbounds":[{"type":"direct"},{"type":"direct","tag":"0"}]}),
        "duplicate outbound",
    );
    reject(
        json!({"certificate_providers":[{"type":"tailscale","tag":""},{"type":"tailscale","tag":"0"}]}),
        "duplicate certificate",
    );
    check_fragment(r#"{"route":{"final":"later"}}"#).unwrap();
}

#[test]
fn empty_containers_do_not_erase_unknown_fields_or_wrong_types() {
    for value in [
        Value::Null,
        json!(true),
        json!([]),
        json!({}),
        json!([{}]),
        json!({"inner":[]}),
    ] {
        reject(json!({"certificate":{"probe_extra":value}}), "probe_extra");
        reject(
            json!({"outbounds":[{"type":"direct","probe_extra":value}]}),
            "probe_extra",
        );
        reject(
            json!({"inbounds":[{"type":"mixed","users":[{"probe_extra":value}]}]}),
            "probe_extra",
        );
        reject(
            json!({"route":{"rules":[{"domain":"example.invalid","action":"reject","probe_extra":value}]}}),
            "probe_extra",
        );
        for version in [1, 2] {
            reject(
                json!({"http_clients":[{"tag":"sample","version":version,"probe_extra":value}]}),
                "probe_extra",
            );
        }
    }
    for value in [json!([]), json!({})] {
        reject(json!({"log":{"level":value}}), "level");
        reject(json!({"outbounds":[{"type":"direct","tag":value}]}), "tag");
    }
    parse(r#"{"certificate":{},"inbounds":[{"type":"socks","users":[]}]}"#).unwrap();
    parse(r#"{"certificate":{"certificate":[]},"inbounds":[{"type":"socks","users":[{}]}]}"#)
        .unwrap();
}

#[test]
fn legacy_record_fragment_rejects_only_the_http1_second_decode_conflict() {
    for tls in [
        json!({"record_fragment":true}),
        json!({"record_fragment":true,"fragment":null}),
        json!({"record_fragment":true,"fragment":false}),
    ] {
        reject(
            json!({"http_clients":[{"tag":"sample","version":1,"tls":tls}]}),
            "record_fragment",
        );
        reject(
            json!({"outbounds":[{"type":"http","server":"192.0.2.1","server_port":443,"version":1,"tls":tls}]}),
            "record_fragment",
        );
        reject(
            json!({"endpoints":[{"type":"masque-client","server":"192.0.2.1","server_port":443,"version":1,"tls":tls}]}),
            "record_fragment",
        );
        for version in [0, 2, 3] {
            parse_merged(&json!({"http_clients":[{"tag":"sample","version":version,"tls":tls}]}))
                .unwrap();
        }
    }
    for tls in [
        json!({"record_fragment":true,"fragment":""}),
        json!({"fragment":"record"}),
        json!({"record_fragment":false}),
    ] {
        parse_merged(&json!({"http_clients":[{"tag":"sample","version":1,"tls":tls}]})).unwrap();
    }
}

#[test]
fn numeric_and_disabled_endpoint_fields_are_still_typed() {
    for (side, window) in [
        ("inbounds", "recv_window_client"),
        ("outbounds", "recv_window"),
    ] {
        for key in ["recv_window_conn", window] {
            for value in [
                json!(-1),
                json!(1.5),
                json!(""),
                json!("1KiB"),
                json!(false),
            ] {
                let mut obj = json!({"type":"hysteria","tls":{"enabled":true},"up_mbps":1,"down_mbps":1,key:value});
                if side == "outbounds" {
                    obj["server"] = json!("192.0.2.1");
                    obj["server_port"] = json!(443);
                }
                reject(json!({side:[obj]}), key);
            }
        }
    }
    for key in ["remote_port", "max_clients", "duplicate_cn"] {
        reject(
            json!({"endpoints":[{"type":"openvpn-server","address":["192.0.2.1/24"],"users":[{}],key:""}]}),
            key,
        );
    }
    for key in ["ping_interval", "ping_restart"] {
        reject(
            json!({"endpoints":[{"type":"openvpn-server","address":["192.0.2.1/24"],"users":[{}],"push":{key:null}}]}),
            key,
        );
    }
}

#[test]
fn shadowtls_handshake_dialers_and_tun_marks_fail_closed() {
    for (key, value, expected) in [
        ("inet4_bind_address", json!(""), "inet4_bind_address"),
        ("inet6_bind_address", json!(""), "inet6_bind_address"),
        ("routing_mark", Value::Null, "routing_mark"),
        ("routing_mark", json!("0x"), "routing_mark"),
        ("network_strategy", json!(""), "network strategy"),
        ("tcp_fast_open", json!(true), "tcp_fast_open"),
    ] {
        let hs = json!({"server":"192.0.2.1","server_port":443,key:value});
        reject(
            json!({"inbounds":[{"type":"shadowtls","handshake":hs}]}),
            expected,
        );
        reject(
            json!({"inbounds":[{"type":"shadowtls","handshake":{"server":"192.0.2.1","server_port":443},"handshake_for_server_name":{"example.invalid":hs}}]}),
            expected,
        );
    }
    for field in [
        "auto_redirect_input_mark",
        "auto_redirect_output_mark",
        "auto_redirect_reset_mark",
    ] {
        reject(
            json!({"inbounds":[{"type":"tun","address":["192.0.2.1/30"],"auto_route":true,"auto_redirect":true,field:null}]}),
            field,
        );
    }
}
