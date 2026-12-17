//! Batch 3 vectors from `ui_lan_test.go`, `ui_warp_test.go`,
//! `ui_profile_test.go`, `ui_capture_test.go` (SBR branch
//! `experimental/libbox/`). WARP/HTTP run against a mock
//! transport; no real Cloudflare traffic.

use super::batch3::*;
use super::{decode, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn json(text: &str) -> Value {
    decode(text).unwrap()
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    match value {
        Value::Object(object) => object.get(key).unwrap_or(&Value::Null),
        _ => &Value::Null,
    }
}

fn text(value: &Value, key: &str) -> String {
    match field(value, key) {
        Value::Str(text) => text.clone(),
        _ => String::new(),
    }
}

// ---- ui_lan_test.go ----

const LAN_ADDRESSES: &str = r#"[
    {"address":"192.168.1.2","interface":"wlan0"},
    {"address":"2001:db8::2","interface":"wlan0"},
    {"address":"10.0.0.2","interface":"eth0"},
    {"address":"192.168.1.2","interface":"wlan0"},
    {"address":"127.0.0.1","interface":"lo"},
    {"address":"fe80::1","interface":"wlan0"},
    {"address":"not-an-address","interface":"wlan0"}
]"#;

#[test]
fn lan_listener_addresses() {
    // (fields, port, listen, lan, endpoints)
    let cases: &[(&str, u16, &str, bool, &[&str])] = &[
        ("", 2080, "127.0.0.1", false, &[]),
        (r#","listen":"127.0.0.1""#, 2080, "127.0.0.1", false, &[]),
        (r#","listen":"::1""#, 2080, "::1", false, &[]),
        (r#","listen":"fe80::1""#, 2080, "fe80::1", true, &[]),
        (
            r#","listen":"0.0.0.0""#,
            2080,
            "0.0.0.0",
            true,
            &["192.168.1.2:2080", "10.0.0.2:2080"],
        ),
        (
            r#","listen":"::""#,
            2080,
            "::",
            true,
            &["192.168.1.2:2080", "[2001:db8::2]:2080", "10.0.0.2:2080"],
        ),
        (
            r#","listen":"192.168.1.2""#,
            2080,
            "192.168.1.2",
            true,
            &["192.168.1.2:2080"],
        ),
        (
            r#","listen":"2001:db8::2""#,
            2080,
            "2001:db8::2",
            true,
            &["[2001:db8::2]:2080"],
        ),
        (
            r#","listen":"0.0.0.0","bind_interface":"eth0""#,
            2080,
            "0.0.0.0",
            true,
            &["10.0.0.2:2080"],
        ),
        (r#","listen":"192.168.1.3""#, 2080, "192.168.1.3", true, &[]),
        (r#","listen":"0.0.0.0""#, 0, "0.0.0.0", true, &[]),
        (
            r#","listen":"0.0.0.0","netns":"other""#,
            2080,
            "0.0.0.0",
            true,
            &[],
        ),
    ];
    for (fields, port, listen, lan, endpoints) in cases {
        let profile = format!(
            r#"{{"inbounds":[{{"type":"mixed","tag":"proxy","listen_port":{port}{fields}}}]}}"#
        );
        let result = read_lan_proxy_listeners(&profile, LAN_ADDRESSES).unwrap();
        let Value::List(listeners) = json(&result) else {
            panic!("listeners not a list: {result}");
        };
        assert_eq!(listeners.len(), 1, "{profile}");
        let got = &listeners[0];
        assert_eq!(text(got, "listen"), *listen, "{profile}");
        assert_eq!(field(got, "lan"), &Value::Bool(*lan), "{profile}");
        assert_eq!(
            field(got, "port"),
            &Value::Num(port.to_string()),
            "{profile}"
        );
        let Value::List(got_endpoints) = field(got, "endpoints") else {
            panic!("endpoints");
        };
        let got_endpoints: Vec<String> = got_endpoints
            .iter()
            .map(|item| match item {
                Value::Str(text) => text.clone(),
                _ => String::new(),
            })
            .collect();
        assert_eq!(got_endpoints, *endpoints, "{profile}");
    }
}

#[test]
fn lan_toggle_preserves_native_configuration() {
    let profile = r#"{
        "inbounds":[
            {"type":"mixed","tag":"mixed-in","listen_port":2080,"users":[{"username":"fixture","password":"fixture-only"}],"udp_timeout":"2m"},
            {"type":"socks","tag":"socks-in","listen":"::1","listen_port":1080,"users":[{"username":"fixture","password":"fixture-only"}]},
            {"type":"http","tag":"http-in","listen":"192.168.1.2","listen_port":3128,"bind_interface":"wlan0","tls":{"enabled":true,"server_name":"proxy.example","certificate_path":"proxy.crt","key_path":"proxy.key"}},
            {"type":"shadowsocks","tag":"encrypted-in","listen":"0.0.0.0","listen_port":8388,"method":"aes-128-gcm","password":"fixture-only"}
        ],
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"rules":[{"inbound":["mixed-in"],"action":"route","outbound":"direct"}],"final":"direct"},
        "log":{"disabled":true},
        "unknown_handwritten":{"keep":12345678901234567890}
    }"#;
    for enabled in [true, false] {
        let updated = set_lan_proxy_enabled(profile, enabled, 7890).unwrap();
        let root = json(&updated);
        let Value::List(inbounds) = field(&root, "inbounds") else {
            panic!("inbounds");
        };
        assert_eq!(inbounds.len(), 4);
        let expected = if enabled {
            ["0.0.0.0", "::", "192.168.1.2"]
        } else {
            ["127.0.0.1", "::1", "127.0.0.1"]
        };
        for (index, want) in expected.iter().enumerate() {
            let actual = text(&inbounds[index], "listen");
            let actual = if actual.is_empty() {
                "127.0.0.1"
            } else {
                &actual
            };
            assert_eq!(actual, *want, "enabled={enabled} inbound {index}");
        }
        // Unknown handwritten fields and big integers survive.
        assert!(updated.contains("12345678901234567890"), "{updated}");
        assert!(updated.contains("\"udp_timeout\": \"2m\""), "{updated}");
        let listeners = read_lan_proxy_listeners(&updated, LAN_ADDRESSES).unwrap();
        let Value::List(listeners) = json(&listeners) else {
            panic!("listeners");
        };
        assert_eq!(listeners.len(), 3);
        assert_eq!(field(&listeners[0], "authentication"), &Value::Bool(true));
        assert_eq!(field(&listeners[1], "authentication"), &Value::Bool(true));
        assert_eq!(field(&listeners[2], "tls"), &Value::Bool(true));
    }
}

#[test]
fn lan_create_and_disable_native_mixed_inbound() {
    let profile = r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#;
    let unchanged = set_lan_proxy_enabled(profile, false, 0).unwrap();
    assert_eq!(
        read_lan_proxy_listeners(&unchanged, LAN_ADDRESSES).unwrap(),
        "[]"
    );
    let created = set_lan_proxy_enabled(profile, true, 2080).unwrap();
    option::parse(&created).unwrap();
    let listeners = json(&read_lan_proxy_listeners(&created, LAN_ADDRESSES).unwrap());
    let Value::List(listeners) = listeners else {
        panic!("listeners");
    };
    assert_eq!(listeners.len(), 1);
    assert_eq!(text(&listeners[0], "type"), "mixed");
    assert_eq!(text(&listeners[0], "tag"), "sbr-lan");
    assert_eq!(field(&listeners[0], "lan"), &Value::Bool(true));
    let disabled = set_lan_proxy_enabled(&created, false, 0).unwrap();
    option::parse(&disabled).unwrap();
    let listeners = json(&read_lan_proxy_listeners(&disabled, LAN_ADDRESSES).unwrap());
    let Value::List(listeners) = listeners else {
        panic!("listeners");
    };
    assert_eq!(field(&listeners[0], "lan"), &Value::Bool(false));
    assert_eq!(field(&listeners[0], "port"), &Value::Num("2080".into()));
}

#[test]
fn lan_new_listener_conflicts_and_validation() {
    for port in [-1, 0, 65536] {
        assert!(set_lan_proxy_enabled("{}", true, port).is_err());
    }
    let profile = r#"{"inbounds":[{"type":"shadowsocks","tag":"sbr-lan","listen":"127.0.0.1","listen_port":2080,"method":"aes-128-gcm","password":"fixture-only"}]}"#;
    assert!(set_lan_proxy_enabled(profile, true, 2080).is_err());
    let created = set_lan_proxy_enabled(profile, true, 3128).unwrap();
    let listeners = json(&read_lan_proxy_listeners(&created, LAN_ADDRESSES).unwrap());
    let Value::List(listeners) = listeners else {
        panic!("listeners");
    };
    assert_eq!(text(&listeners[0], "tag"), "sbr-lan-2");
    for invalid in [
        "mixed-port: 7890\nallow-lan: true",
        r#"{"inbounds":[{"type":"mixed","listen":"invalid-address","listen_port":2080}]}"#,
        r#"{"inbounds":[{"type":"mixed","listen_port":65536}]}"#,
    ] {
        assert!(
            set_lan_proxy_enabled(invalid, true, 2080).is_err(),
            "{invalid}"
        );
    }
}

// ---- ui_capture_migration.go ----

#[test]
fn capture_migration_drops_and_relocates() {
    // No markers: byte-identical.
    let plain = r#"{"experimental":{"mitm":{"enabled":true,"hosts":["a.com"]}}}"#;
    assert_eq!(remove_retired_capture_options(plain).unwrap(), plain);
    // http_debug dropped, unrelated fields kept.
    let retired = r#"{"log":{"level":"warn"},"experimental":{"http_debug":{"enabled":true},"clash_api":{"external_controller":"127.0.0.1:9090"}}}"#;
    let migrated = remove_retired_capture_options(retired).unwrap();
    assert!(!migrated.contains("http_debug"), "{migrated}");
    assert!(migrated.contains("clash_api"), "{migrated}");
    // Nested mitm/scripts relocate without widening scope:
    // disabled parent + excluded_hosts disables mitm, default
    // ports filled, only referenced resources copied.
    let nested = r#"{"experimental":{"http_rewrite":{"enabled":false,"ports":[443],"packages":["com.example"],"max_body_bytes":1024,"mitm":{"hosts":["*.example.com"],"excluded_hosts":["api.example.com"]},"scripts":[{"name":"s","resource":"used"}],"resources":{"used":{"data_type":"base64","data":"eA=="},"unused":{"data_type":"base64","data":"eQ=="}},"url_rewrite":[]}}}"#;
    let migrated = json(&remove_retired_capture_options(nested).unwrap());
    let experimental = field(&migrated, "experimental").clone();
    let mitm = field(&experimental, "mitm").clone();
    assert_eq!(field(&mitm, "enabled"), &Value::Bool(false));
    assert!(field(&mitm, "excluded_hosts") == &Value::Null);
    let Value::List(ports) = field(&mitm, "ports") else {
        panic!("ports");
    };
    assert_eq!(ports.len(), 1); // scope ports copied, not defaults
    let scripts = field(&experimental, "scripts").clone();
    assert_eq!(field(&scripts, "enabled"), &Value::Bool(false));
    assert_eq!(
        field(&scripts, "max_body_bytes"),
        &Value::Num("1024".into())
    );
    let resources = field(&scripts, "resources").clone();
    assert!(field(&resources, "used") != &Value::Null);
    assert!(field(&resources, "unused") == &Value::Null);
    let rewrite = field(&experimental, "http_rewrite").clone();
    assert!(field(&rewrite, "mitm") == &Value::Null);
    assert!(field(&rewrite, "scripts") == &Value::Null);
    assert!(field(&rewrite, "resources") != &Value::Null);
    // Enabled parent, no exclusions: mitm stays enabled (no
    // enabled key forced), default ports when none in scope.
    let enabled = r#"{"experimental":{"http_rewrite":{"enabled":true,"mitm":{"enabled":true,"hosts":["a.com"]}}}}"#;
    let migrated = json(&remove_retired_capture_options(enabled).unwrap());
    let mitm = field(field(&migrated, "experimental"), "mitm").clone();
    assert_eq!(field(&mitm, "enabled"), &Value::Bool(true));
    let Value::List(ports) = field(&mitm, "ports") else {
        panic!("ports");
    };
    assert_eq!(ports.len(), 4);
    // Conflicts are explicit errors.
    let conflict = r#"{"experimental":{"mitm":{},"http_rewrite":{"mitm":{"hosts":[]}}}}"#;
    assert!(remove_retired_capture_options(conflict)
        .unwrap_err()
        .contains("both experimental.mitm and http_rewrite.mitm exist"));
    let conflict = r#"{"experimental":{"scripts":{},"http_rewrite":{"scripts":[]}}}"#;
    assert!(remove_retired_capture_options(conflict)
        .unwrap_err()
        .contains("both experimental.scripts and http_rewrite.scripts exist"));
}

// ---- profile_import.go ----

#[test]
fn profile_content_round_trip_and_versions() {
    for content in [
        ProfileContent {
            name: "Local".into(),
            profile_type: 0,
            config: "{\"log\":{}}".into(),
            remote_path: String::new(),
            auto_update: false,
            auto_update_interval: 0,
            last_updated: 0,
        },
        ProfileContent {
            name: "Remote 订阅".into(),
            profile_type: 2,
            config: "{}".into(),
            remote_path: "https://example.com/sub".into(),
            auto_update: true,
            auto_update_interval: 3600,
            last_updated: 1_700_000_000,
        },
        ProfileContent {
            name: "iCloud".into(),
            profile_type: 1,
            config: "{}".into(),
            remote_path: "path".into(),
            auto_update: false,
            auto_update_interval: 0,
            last_updated: 0,
        },
    ] {
        let encoded = encode_profile_content(&content);
        assert_eq!(decode_profile_content(&encoded).unwrap(), content);
    }
    // Version 0 remote: no auto_update_interval field.
    let mut plain = Vec::new();
    let push_string = |plain: &mut Vec<u8>, text: &str| {
        plain.push(text.len() as u8);
        plain.extend_from_slice(text.as_bytes());
    };
    push_string(&mut plain, "old");
    plain.extend_from_slice(&2i32.to_be_bytes());
    push_string(&mut plain, "{}");
    push_string(&mut plain, "https://x");
    plain.push(1);
    plain.extend_from_slice(&42i64.to_be_bytes());
    let mut data = vec![3u8, 0u8];
    {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(&mut data, flate2::Compression::default());
        encoder.write_all(&plain).unwrap();
        encoder.finish().unwrap();
    }
    let decoded = decode_profile_content(&data).unwrap();
    assert_eq!(decoded.name, "old");
    assert!(decoded.auto_update);
    assert_eq!(decoded.auto_update_interval, 0);
    assert_eq!(decoded.last_updated, 42);
    // Invalid message type / truncated.
    assert_eq!(
        decode_profile_content(&[9, 1]).unwrap_err(),
        "invalid message"
    );
    assert!(decode_profile_content(&[3, 1, 0, 1, 2]).is_err());
    assert!(decode_profile_content(&[]).is_err());
}

// ---- mock transport ----

type MockHandler = Box<dyn Fn(&HttpRequest, usize) -> Result<HttpResponse, NetError> + Send + Sync>;

struct MockTransport {
    handler: MockHandler,
    calls: AtomicUsize,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockTransport {
    fn new(
        handler: impl Fn(&HttpRequest, usize) -> Result<HttpResponse, NetError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(MockTransport {
            handler: Box::new(handler),
            calls: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
        })
    }
}

impl HttpTransport for MockTransport {
    fn round_trip(
        &self,
        request: &HttpRequest,
        _cancelled: &AtomicBool,
    ) -> Result<HttpResponse, NetError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.requests.lock().unwrap().push(request.clone());
        (self.handler)(request, call)
    }
}

fn ok(body: &str) -> Result<HttpResponse, NetError> {
    Ok(HttpResponse {
        status: 200,
        headers: Vec::new(),
        body: body.as_bytes().to_vec(),
    })
}

fn header<'a>(request: &'a HttpRequest, name: &str) -> &'a str {
    request
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .unwrap_or_default()
}

fn body_json(request: &HttpRequest) -> Value {
    json(&String::from_utf8_lossy(&request.body))
}

// ---- ui_warp_test.go ----

fn warp_peer_pem() -> (String, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let der = key.public_key_der();
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        crate::processing::base64_encode(&der)
    );
    (pem, der)
}

fn warp_enrollment(peer: &str, v4: &str, v6: &str) -> String {
    format!(
        r#"{{"id":"mock-device","token":"mock-secret-api-token","account":{{"license":"mock-secret-license"}},"config":{{"interface":{{"addresses":{{"v4":"{v4}","v6":"{v6}"}}}},"peers":[{{"public_key":{},"endpoint":{{"v4":"162.159.198.1:443","host":"162.159.198.1:443"}}}}]}}}}"#,
        serde_json::to_string(peer).unwrap()
    )
}

#[test]
fn warp_two_phase_masque_registration() {
    let (peer_pem, peer_der) = warp_peer_pem();
    let enrollment = warp_enrollment(&peer_pem, "172.16.0.2", "2001:db8::2");
    let mock = MockTransport::new(move |request, call| {
        assert_eq!(header(request, "user-agent"), "WARP for Android");
        assert_eq!(header(request, "cf-client-version"), "a-6.35-4471");
        assert_eq!(
            header(request, "content-type"),
            "application/json; charset=UTF-8"
        );
        let body = body_json(request);
        match call {
            1 => {
                assert_eq!(request.method, "POST");
                assert!(request.url.ends_with("/reg"), "{}", request.url);
                assert_eq!(header(request, "authorization"), "");
                assert_eq!(text(&body, "key_type"), "curve25519");
                assert_eq!(text(&body, "tunnel_type"), "wireguard");
                assert_eq!(text(&body, "serial_number").len(), 16);
                assert!(!text(&body, "tos").is_empty());
                let key = option::base64_decode_strict(&text(&body, "key")).unwrap();
                assert_eq!(key.len(), 32);
                ok(r#"{"id":"mock-device","token":"mock-secret-api-token"}"#)
            }
            2 => {
                assert_eq!(request.method, "PATCH");
                assert!(request.url.ends_with("/reg/mock-device"));
                assert_eq!(
                    header(request, "authorization"),
                    "Bearer mock-secret-api-token"
                );
                assert_eq!(text(&body, "key_type"), "secp256r1");
                assert_eq!(text(&body, "tunnel_type"), "masque");
                let der = option::base64_decode_strict(&text(&body, "key")).unwrap();
                assert_eq!(der.len(), 91); // SPKI P-256
                ok(&enrollment)
            }
            _ => panic!("registration repeated a non-idempotent request"),
        }
    });
    let task = WarpTask::with_transport(mock.clone(), "https://api.example.test/v0");
    let result = task.register("WARP", 3).unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
    for secret in [
        "mock-device",
        "mock-secret-api-token",
        "mock-secret-license",
    ] {
        assert!(!result.contains(secret), "credential leaked: {secret}");
    }
    let node = json(&result);
    assert_eq!(text(&node, "type"), "masque-client");
    assert_eq!(text(&node, "server"), "162.159.198.2");
    assert_eq!(field(&node, "server_port"), &Value::Num("443".into()));
    assert_eq!(field(&node, "version"), &Value::Num("3".into()));
    assert_eq!(text(&node, "protocol"), "cf-connect-ip");
    assert_eq!(text(&node, "http2_connect_mode"), "plain");
    assert_eq!(
        field(&node, "capsule_include_context_id"),
        &Value::Bool(false)
    );
    let Value::List(addresses) = field(&node, "address") else {
        panic!("address");
    };
    assert_eq!(
        addresses,
        &vec![
            Value::Str("172.16.0.2/32".into()),
            Value::Str("2001:db8::2/128".into())
        ]
    );
    use sha2::Digest;
    let peer_hash = crate::processing::base64_encode(&sha2::Sha256::digest(&peer_der));
    let tls = field(&node, "tls").clone();
    assert_eq!(
        field(&tls, "certificate_public_key_sha256"),
        &Value::List(vec![Value::Str(peer_hash)])
    );
    // Deviation: this kernel's masque-client does not implement
    // cf-connect-ip yet, so config check / node merge refuse the
    // node explicitly (never silently) until the endpoint lands.
    let check = option::parse(&format!(r#"{{"endpoints":[{result}]}}"#)).unwrap_err();
    assert!(check.to_string().contains("cf-connect-ip"), "{check}");
    let merge = super::add_config_nodes(
        r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]}]}"#,
        &format!("[{result}]"),
        false,
    );
    match merge {
        Ok(update) => {
            assert_eq!(update.added, 0);
            assert_eq!(update.skipped, 1);
        }
        Err(message) => assert!(message.contains("cf-connect-ip"), "{message}"),
    }
    // One-shot: reuse is an explicit error, no more API calls.
    assert!(task
        .register("again", 2)
        .unwrap_err()
        .contains("already used"));
    assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn warp_http2_disables_fallback() {
    let (peer_pem, _) = warp_peer_pem();
    let enrollment = warp_enrollment(&peer_pem, "172.16.0.2", "2001:db8::2");
    let mock = MockTransport::new(move |_, call| {
        if call == 1 {
            ok(r#"{"id":"mock-device","token":"mock-secret-api-token"}"#)
        } else {
            ok(&enrollment)
        }
    });
    let task = WarpTask::with_transport(mock, "https://api.example.test");
    let node = json(&task.register("WARP H2", 2).unwrap());
    assert_eq!(field(&node, "version"), &Value::Num("2".into()));
    assert_eq!(field(&node, "disable_version_fallback"), &Value::Bool(true));
}

#[test]
fn warp_wireguard_registration_and_merge() {
    let peer_secret = x25519_dalek::StaticSecret::from([7u8; 32]);
    let peer_key =
        crate::processing::base64_encode(x25519_dalek::PublicKey::from(&peer_secret).as_bytes());
    let response = format!(
        r#"{{"id":"mock-device","token":"mock-secret-api-token","account":{{"license":"mock-secret-license"}},"config":{{"client_id":"AID/","interface":{{"addresses":{{"v4":"172.16.0.2","v6":"2001:db8::2"}}}},"peers":[{{"public_key":"{peer_key}","endpoint":{{"host":"162.159.192.12:500","v4":"162.159.192.1:2408","v6":"[2606:4700:d0::1]:2408"}}}}]}}}}"#
    );
    let registered_key = Arc::new(Mutex::new(String::new()));
    let registered_clone = registered_key.clone();
    let mock = MockTransport::new(move |request, call| {
        assert_eq!(call, 1, "WireGuard must register exactly once");
        assert_eq!(request.method, "POST");
        let body = body_json(request);
        assert_eq!(text(&body, "key_type"), "curve25519");
        *registered_clone.lock().unwrap() = text(&body, "key");
        ok(&response)
    });
    let task = WarpTask::with_transport(mock.clone(), "https://api.example.test");
    let result = task.register_wireguard(" WARP ").unwrap();
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    for secret in [
        "mock-device",
        "mock-secret-api-token",
        "mock-secret-license",
    ] {
        assert!(!result.contains(secret));
    }
    let node = json(&result);
    assert_eq!(text(&node, "type"), "wireguard");
    assert_eq!(text(&node, "tag"), "WARP");
    assert_eq!(field(&node, "mtu"), &Value::Num("1280".into()));
    let Value::List(peers) = field(&node, "peers") else {
        panic!("peers");
    };
    assert_eq!(peers.len(), 1);
    assert_eq!(text(&peers[0], "address"), "162.159.192.12");
    assert_eq!(field(&peers[0], "port"), &Value::Num("500".into()));
    assert_eq!(text(&peers[0], "public_key"), peer_key);
    assert_eq!(
        field(&peers[0], "reserved"),
        &Value::List(vec![
            Value::Num("0".into()),
            Value::Num("128".into()),
            Value::Num("255".into())
        ])
    );
    let private = option::base64_decode_strict(&text(&node, "private_key")).unwrap();
    assert_eq!(private.len(), 32);
    assert_eq!(private[0] & 7, 0);
    assert_eq!(private[31] & 128, 0);
    assert_ne!(private[31] & 64, 0);
    let mut private_array = [0u8; 32];
    private_array.copy_from_slice(&private);
    let derived = crate::processing::base64_encode(
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_array)).as_bytes(),
    );
    assert_eq!(derived, *registered_key.lock().unwrap());
    option::parse(&format!(r#"{{"endpoints":[{result}]}}"#)).unwrap();
    let update = super::add_config_nodes(
        r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]}]}"#,
        &format!("[{result}]"),
        false,
    )
    .unwrap();
    assert_eq!(update.added, 1);
}

#[test]
fn warp_failures_never_retry_or_expose_response() {
    for status in [302u16, 400, 403, 429, 500] {
        let mock = MockTransport::new(move |_, _| {
            Ok(HttpResponse {
                status,
                headers: vec![(
                    "location".to_string(),
                    "https://elsewhere.example/".to_string(),
                )],
                body: b"mock-secret-api-token mock-device".to_vec(),
            })
        });
        let task = WarpTask::with_transport(mock.clone(), "https://api.example.test");
        let error = task.register_wireguard("WARP").unwrap_err();
        assert_eq!(mock.calls.load(Ordering::SeqCst), 1, "status {status}");
        assert!(!error.contains("mock-secret"), "{error}");
        assert!(!error.contains("mock-device"), "{error}");
        if status == 429 {
            assert!(error.contains("rate limited"), "{error}");
        } else {
            assert!(error.contains(&format!("HTTP {status}")), "{error}");
        }
    }
    // Network failure / timeout / cancellation wording.
    for (net, want) in [
        (NetError::Failed, "network request failed"),
        (NetError::Timeout, "network timeout"),
        (NetError::Cancelled, "context canceled"),
    ] {
        let mock = MockTransport::new(move |_, _| Err(net));
        let task = WarpTask::with_transport(mock, "https://api.example.test");
        assert!(task.register("WARP", 2).unwrap_err().contains(want));
    }
    // Invalid name/version rejected before any API call; the task
    // is still consumed (Go marks used first).
    let mock = MockTransport::new(|_, _| ok("{}"));
    let task = WarpTask::with_transport(mock.clone(), "https://api.example.test");
    assert!(task.register("  ", 2).is_err());
    assert_eq!(mock.calls.load(Ordering::SeqCst), 0);
    assert!(task
        .register("WARP", 2)
        .unwrap_err()
        .contains("already used"));
    let mock = MockTransport::new(|_, _| ok("{}"));
    let task = WarpTask::with_transport(mock, "https://api.example.test");
    assert!(task
        .register("WARP", 4)
        .unwrap_err()
        .contains("must be 0, 2 or 3"));
    // Malformed enrollment: missing addresses / bad peer key.
    let mock = MockTransport::new(|_, call| {
        if call == 1 {
            ok(r#"{"id":"mock-device","token":"t"}"#)
        } else {
            ok(
                r#"{"id":"mock-device","token":"t","config":{"interface":{"addresses":{}},"peers":[]}}"#,
            )
        }
    });
    let task = WarpTask::with_transport(mock, "https://api.example.test");
    assert!(task
        .register("WARP", 3)
        .unwrap_err()
        .contains("missing interface addresses"));
}

// ---- ui_profile_test.go ProfileGet ----

#[test]
fn profile_get_redirect_auth_and_errors() {
    let mock = MockTransport::new(|request, _| {
        assert_eq!(header(request, "user-agent"), "SFA test");
        if request.url.contains("/redirect") {
            return Ok(HttpResponse {
                status: 302,
                headers: vec![(
                    "location".to_string(),
                    "https://cdn.example/profile.json?token=x".to_string(),
                )],
                body: Vec::new(),
            });
        }
        if request.url.contains("cdn.example") {
            return ok(r#"{"log":{"level":"warn"}}"#);
        }
        if request.url.contains("/auth") {
            // Basic auth from URL userinfo.
            assert_eq!(
                header(request, "authorization"),
                "Basic dXNlcjpwYXNzd29yZA=="
            );
            return ok("{}");
        }
        if request.url.contains("/loop") {
            return Ok(HttpResponse {
                status: 302,
                headers: vec![("location".to_string(), "/loop".to_string())],
                body: Vec::new(),
            });
        }
        Ok(HttpResponse {
            status: 503,
            headers: Vec::new(),
            body: b"secret error body".to_vec(),
        })
    });
    let task = HttpTask::with_transport(mock);
    assert_eq!(
        task.profile_get("https://example.com/redirect", "SFA test")
            .unwrap(),
        r#"{"log":{"level":"warn"}}"#
    );
    assert_eq!(
        task.profile_get("https://user:password@example.com/auth", "SFA test")
            .unwrap(),
        "{}"
    );
    assert!(task
        .profile_get("https://example.com/loop", "SFA test")
        .unwrap_err()
        .contains("redirect loop"));
    let error = task
        .profile_get("https://example.com/down", "SFA test")
        .unwrap_err();
    assert_eq!(error, "HTTP 503 Service Unavailable");
    for invalid in [
        "file:///profile.json",
        "https:///profile.json",
        "://invalid",
    ] {
        assert!(task.profile_get(invalid, "SFA test").is_err(), "{invalid}");
    }
    // Cancellation.
    task.close();
    assert!(task
        .profile_get("https://example.com/auth", "SFA test")
        .unwrap_err()
        .contains("canceled"));
}
