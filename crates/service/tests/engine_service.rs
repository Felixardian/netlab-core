//! Service domain integration tests (Phase 3g-1):
//! formerly unit tests inside engine service_runtime /
//! services / cert_provider; they drive a full engine,
//! so they live here with a dev-only engine dependency
//! (same split as crates/group/tests and
//! crates/dns/tests). Shipped service code never
//! depends on engine.

use common::Target;
use engine::Engine;
use serde_json::{json, Value};
use service::cert_provider::*;
use service::service_runtime::*;
use service::services::*;
use service::ServiceManager;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[test]
fn endpoint_status_tunnel_info_dns() {
    // S2: tunnelInfo.dns carries the negotiated general
    // resolvers for openconnect (field 6), openvpn-client
    // (field 6) and ikev2-client (field 7).
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "endpoints":[
              {"type":"openconnect","tag":"oc","server":"vpn.example.com"},
              {"type":"openvpn-client","tag":"ovpn","server":"vpn.example.com"},
              {"type":"ikev2-client","tag":"ike","server":"vpn.example.com",
               "pre_shared_key":"secret"}
            ]}"#,
    )
    .unwrap();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    for tag in ["oc", "ovpn", "ike"] {
        engine.record_endpoint_status(
            tag,
            EndpointStatusRecord {
                state: "connected".into(),
                connected_since: 1_700_000_000,
                addresses: vec!["10.8.0.2/24".into()],
                dns: vec!["10.8.0.1".into(), "2001:db8::53".into()],
                mtu: 1400,
                ..Default::default()
            },
        );
    }
    let dns_of = |endpoint_type: &str, dns_field: u32| -> Vec<String> {
        let message = api_endpoint_status_message(&engine, endpoint_type);
        let status = proto_wire::Reader::new(&message)
            .bytes_field(1)
            .expect("status entry")
            .to_vec();
        let tunnel = proto_wire::Reader::new(&status)
            .bytes_field(6)
            .expect("tunnelInfo")
            .to_vec();
        let mut reader = proto_wire::Reader::new(&tunnel);
        let mut dns = Vec::new();
        while let Some((field, _, value)) = reader.next_field() {
            if field == dns_field {
                if let proto_wire::FieldValue::Bytes(bytes) = value {
                    dns.push(String::from_utf8_lossy(bytes).into_owned());
                }
            }
        }
        dns
    };
    let expected = vec!["10.8.0.1".to_string(), "2001:db8::53".to_string()];
    assert_eq!(dns_of("openconnect", 6), expected);
    assert_eq!(dns_of("openvpn-client", 6), expected);
    assert_eq!(dns_of("ikev2-client", 7), expected);
}

// ---- S2 network quality (common/networkquality) ----

#[tokio::test]
async fn nq_serial_against_mock_mensura() {
    // Full Run against a mock config/download/upload
    // server, serial with a 2s budget (1s per direction):
    // capacities measured, final progress carries them.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = vec![0u8; 16384];
                loop {
                    // Read one request head.
                    let head_end = loop {
                        if let Some(position) =
                            buffer.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            break position + 4;
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                    buffer.drain(..head_end);
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let close = head.to_ascii_lowercase().contains("connection: close");
                    if path == "/upload" {
                        // Answer immediately; the client
                        // keeps uploading until cancelled.
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                        let _ = stream.flush().await;
                        // Drain upload chunks until close.
                        loop {
                            match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {}
                            }
                        }
                    }
                    let body: Vec<u8> = match path.as_str() {
                        "/config" => format!(
                            r#"{{"version":1,"urls":{{"small_https_download_url":"http://{mock_addr}/small","large_https_download_url":"http://{mock_addr}/large","https_upload_url":"http://{mock_addr}/upload"}}}}"#
                        )
                        .into_bytes(),
                        "/small" => vec![0u8; 1024],
                        _ => vec![0u8; 1024 * 1024],
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{}\r\n",
                        body.len(),
                        if close { "Connection: close\r\n" } else { "" }
                    );
                    if stream.write_all(response.as_bytes()).await.is_err()
                        || stream.write_all(&body).await.is_err()
                    {
                        return;
                    }
                    let _ = stream.flush().await;
                    if close {
                        return;
                    }
                }
            });
        }
    });
    let _host_engine =
        Engine::new(option::parse(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap());
    let engine = _host_engine.service_manager().clone();
    let mut request = Vec::new();
    proto_wire::string(&mut request, 1, &format!("http://{mock_addr}/config"));
    proto_wire::string(&mut request, 2, "direct");
    proto_wire::boolean(&mut request, 3, true);
    proto_wire::int32(&mut request, 4, 2);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    let task = runtime::spawn_scoped({
        let engine = engine.clone();
        async move { api_network_quality_test(&engine, &request, &tx).await }
    });
    let mut messages = Vec::new();
    while let Some(message) = rx.recv().await {
        messages.push(message);
    }
    let (code, _) = task.await.unwrap();
    assert_eq!(code, GRPC_OK);
    let final_message = messages.last().unwrap();
    let mut reader = proto_wire::Reader::new(final_message);
    let mut fields = std::collections::HashMap::new();
    while let Some((field, _, value)) = reader.next_field() {
        if let proto_wire::FieldValue::Varint(value) = value {
            fields.insert(field, value);
        }
    }
    assert_eq!(fields.get(&1), Some(&3), "phase done: {fields:?}");
    assert_eq!(fields.get(&8), Some(&1), "isFinal");
    assert!(
        fields.get(&2).copied().unwrap_or(0) > 0,
        "download capacity measured: {fields:?}"
    );
    assert!(
        fields.get(&3).copied().unwrap_or(0) > 0,
        "upload capacity measured: {fields:?}"
    );
    // Idle latency may be 0ms on loopback and is then
    // omitted from the proto, like official.
}

fn auth_test_engine() -> (Arc<Engine>, Arc<ServiceManager>) {
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "endpoints":[
              {"type":"openconnect","tag":"oc","server":"vpn.example.com"},
              {"type":"openvpn-client","tag":"ovpn","server":"vpn.example.com"},
              {"type":"wireguard","tag":"wg",
               "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
               "address":["10.0.0.2/32"],
               "peers":[{"address":"127.0.0.1","port":51820,
                 "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                 "allowed_ips":["0.0.0.0/0"]}]}
            ]}"#,
    )
    .unwrap();
    let host_engine = Engine::new(options);
    let manager = host_engine.service_manager().clone();
    (host_engine, manager)
}

fn proto_string_field(message: &[u8], field: u32) -> Option<String> {
    proto_wire::Reader::new(message).string_field(field)
}

#[tokio::test]
async fn auth_pending_status_and_submit_chain() {
    let (_host_engine, engine) = auth_test_engine();
    let broker = adapter::AuthChallengeBroker::new();
    engine.register_vpn_auth_broker("ovpn", broker.clone());
    let waiter = {
        let broker = broker.clone();
        tokio::spawn(async move {
            broker
                .request(adapter::VpnAuthChallenge {
                    message: "Enter OTP".into(),
                    username: "alice".into(),
                    form: Some(adapter::VpnAuthForm {
                        fields: vec![adapter::VpnAuthFormField {
                            submission_key: "secret".into(),
                            name: "secret".into(),
                            label: "Enter OTP".into(),
                            kind: "password".into(),
                            ..Default::default()
                        }],
                    }),
                    ..Default::default()
                })
                .await
        })
    };
    let pending = loop {
        if let Some(pending) = broker.pending() {
            break pending;
        }
        tokio::task::yield_now().await;
    };
    // Legacy openvpn status: auth-pending + challenge kind secret.
    let message = api_endpoint_status_message(&engine, "openvpn-client");
    let status = proto_wire::Reader::new(&message)
        .bytes_field(1)
        .unwrap()
        .to_vec();
    assert_eq!(
        proto_string_field(&status, 2).as_deref(),
        Some("auth-pending")
    );
    assert_eq!(
        proto_string_field(&status, 3).as_deref(),
        Some("Authentication required")
    );
    let challenge = proto_wire::Reader::new(&status)
        .bytes_field(4)
        .unwrap()
        .to_vec();
    assert_eq!(
        proto_string_field(&challenge, 1).as_deref(),
        Some(pending.id.as_str())
    );
    assert_eq!(proto_string_field(&challenge, 2).as_deref(), Some("secret"));
    assert_eq!(proto_string_field(&challenge, 3).as_deref(), Some("alice"));
    assert_eq!(
        proto_string_field(&challenge, 6).as_deref(),
        Some("Enter OTP")
    );
    // Generic VPN status carries the same challenge at field 9.
    let message = api_vpn_status_message(&engine);
    let mut reader = proto_wire::Reader::new(&message);
    let mut ovpn_status = Vec::new();
    while let Some((field, _, value)) = reader.next_field() {
        if field == 1 {
            if let proto_wire::FieldValue::Bytes(bytes) = value {
                if proto_string_field(bytes, 1).as_deref() == Some("ovpn") {
                    ovpn_status = bytes.to_vec();
                }
            }
        }
    }
    assert_eq!(
        proto_string_field(&ovpn_status, 3).as_deref(),
        Some("OpenVPN")
    );
    assert_eq!(
        proto_string_field(&ovpn_status, 4).as_deref(),
        Some("auth-pending")
    );
    assert!(proto_wire::Reader::new(&ovpn_status)
        .bytes_field(9)
        .is_some());

    // Submit via legacy openvpn submission proto.
    let mut request = Vec::new();
    proto_wire::string(&mut request, 1, "ovpn");
    proto_wire::string(&mut request, 2, &pending.id);
    proto_wire::string(&mut request, 3, "alice");
    proto_wire::string(&mut request, 5, "123456");
    let (code, message, _) =
        api_vpn_auth_dispatch(&engine, "SubmitOpenVPNChallengeResponse", &request);
    assert_eq!((code, message.as_str()), (GRPC_OK, ""));
    let response = waiter.await.unwrap().unwrap();
    assert_eq!(response.value("secret"), "123456");
    assert_eq!(response.value("username"), "alice");
    // No longer pending.
    let (code, message, _) =
        api_vpn_auth_dispatch(&engine, "SubmitOpenVPNChallengeResponse", &request);
    assert_eq!(code, GRPC_FAILED_PRECONDITION);
    assert_eq!(message, "no pending VPN authentication challenge");
}

#[test]
fn auth_dispatch_resolve_errors() {
    let (_host_engine, engine) = auth_test_engine();
    let mut request = Vec::new();
    proto_wire::string(&mut request, 1, "missing");
    proto_wire::string(&mut request, 2, "challenge-1");
    let (code, message, _) = api_vpn_auth_dispatch(&engine, "CancelVPNAuthChallenge", &request);
    assert_eq!(code, GRPC_NOT_FOUND_EARLY);
    assert_eq!(message, "endpoint not found: missing");
    // WireGuard is not a VPNAuthEndpoint.
    let mut request = Vec::new();
    proto_wire::string(&mut request, 1, "wg");
    proto_wire::string(&mut request, 2, "challenge-1");
    let (code, message, _) = api_vpn_auth_dispatch(&engine, "SubmitVPNAuthResponse", &request);
    assert_eq!(code, GRPC_INVALID_ARGUMENT);
    assert_eq!(
        message,
        "endpoint does not support the requested VPN authentication: wg"
    );
    // Configured but not started: no pending challenge.
    let mut request = Vec::new();
    proto_wire::string(&mut request, 1, "oc");
    proto_wire::string(&mut request, 2, "challenge-1");
    let (code, message, _) =
        api_vpn_auth_dispatch(&engine, "CancelOpenConnectAuthChallenge", &request);
    assert_eq!(code, GRPC_FAILED_PRECONDITION);
    assert_eq!(message, "no pending VPN authentication challenge");
}

#[tokio::test]
async fn openvpn_missing_credentials_auth_pending_then_cancel() {
    // Full chain: start_endpoints returns with the endpoint
    // auth-pending (no username configured), status shows
    // the credentials challenge, cancel terminates the
    // attempt into error status.
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "endpoints":[{"type":"openvpn-client","tag":"ovpn",
              "server":"127.0.0.1","server_port":1194}],
            "route":{"final":"direct"}}"#,
    )
    .unwrap();
    let _host_engine = Engine::new(options);
    _host_engine.start_endpoints().await.unwrap();
    let engine = _host_engine.service_manager().clone();
    let pending = {
        let mut found = None;
        for _ in 0..200 {
            if let Some(challenge) = api_pending_challenge(&engine, "ovpn") {
                found = Some(challenge);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        found.expect("auth-pending challenge published")
    };
    let form = pending.form.as_ref().unwrap();
    let keys: Vec<&str> = form
        .fields
        .iter()
        .map(|field| field.submission_key.as_str())
        .collect();
    assert_eq!(keys, ["username", "password"]);
    let message = api_endpoint_status_message(&engine, "openvpn-client");
    let status = proto_wire::Reader::new(&message)
        .bytes_field(1)
        .unwrap()
        .to_vec();
    assert_eq!(
        proto_string_field(&status, 2).as_deref(),
        Some("auth-pending")
    );
    let challenge = proto_wire::Reader::new(&status)
        .bytes_field(4)
        .unwrap()
        .to_vec();
    assert_eq!(
        proto_string_field(&challenge, 2).as_deref(),
        Some("credentials")
    );

    let mut request = Vec::new();
    proto_wire::string(&mut request, 1, "ovpn");
    proto_wire::string(&mut request, 2, &pending.id);
    let (code, _, _) = api_vpn_auth_dispatch(&engine, "CancelOpenVPNChallenge", &request);
    assert_eq!(code, GRPC_OK);
    // Terminal error recorded.
    let mut state = String::new();
    for _ in 0..200 {
        state = engine
            .endpoint_status_record("ovpn")
            .map(|record| record.state)
            .unwrap_or_default();
        if state == "error" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(state, "error");
    assert!(api_pending_challenge(&engine, "ovpn").is_none());
}

#[test]
fn v2ray_stats_allowlist_and_query_semantics() {
    // stats.go: empty allow-lists count nothing.
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "experimental":{"v2ray_api":{"listen":"127.0.0.1:0",
            "stats":{"enabled":true,"outbounds":["direct"]}}}}"#,
    )
    .unwrap();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    let target = Target {
        host: "example.com".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    };
    let (up, _) = engine.stats_counters_for(&target, "direct");
    assert_eq!(up.len(), 1);
    let (up, _) = engine.stats_counters_for(&target, "block");
    assert!(up.is_empty());

    // E10: the user counter keys on metadata.User, not
    // AuthUser (stats.go RoutedConnection).
    let options = option::parse(
        r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "experimental":{"v2ray_api":{"listen":"127.0.0.1:0",
            "stats":{"enabled":true,"users":["alice"]}}}}"#,
    )
    .unwrap();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    let mut target = target;
    target.meta.auth_user = Some("alice".into());
    let (up, _) = engine.stats_counters_for(&target, "direct");
    assert!(up.is_empty(), "auth_user alone must not count");
    target.meta.user = Some("alice".into());
    let (up, down) = engine.stats_counters_for(&target, "direct");
    assert_eq!(up.len(), 1);
    assert_eq!(down.len(), 1);
    // The counter was created under the user>>> name.
    let mut message = Vec::new();
    proto_string(&mut message, 1, "user>>>alice>>>traffic>>>uplink");
    let (status, _, _) = engine.v2ray_api_dispatch(
        "/v2ray.core.app.stats.command.StatsService/GetStats",
        &message,
    );
    assert_eq!(status, 0);

    // GetStats unknown name errors like upstream.
    let mut message = Vec::new();
    proto_string(&mut message, 1, "outbound>>>nope>>>traffic>>>uplink");
    let (status, text, _) = engine.v2ray_api_dispatch(
        "/v2ray.core.app.stats.command.StatsService/GetStats",
        &message,
    );
    assert_eq!(status, 2);
    assert_eq!(
        text.as_deref(),
        Some("outbound>>>nope>>>traffic>>>uplink not found.")
    );

    // QueryStats: patterns field 3, duplicate pattern hits
    // duplicate the counter.
    engine
        .host()
        .stat_counter("outbound>>>direct>>>traffic>>>uplink")
        .store(7, Ordering::Relaxed);
    let mut message = Vec::new();
    proto_string(&mut message, 3, "direct");
    proto_string(&mut message, 3, "uplink");
    let (status, _, payload) = engine.v2ray_api_dispatch(
        "/v2ray.core.app.stats.command.StatsService/QueryStats",
        &message,
    );
    assert_eq!(status, 0);
    let payload = payload.unwrap();
    let fields = proto_fields(&payload);
    // uplink counter matched twice, downlink once.
    assert_eq!(fields.len(), 3);
}

#[tokio::test]
async fn close_hook_stops_ticker_loop() {
    // N6: close_ntp stops the periodic loop promptly
    // (upstream Service.Close) instead of it running until
    // engine drop / next wake check.
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let requests = Arc::new(AtomicU64::new(0));
    let counter = requests.clone();
    let server_task = runtime::spawn_scoped(async move {
        let mut buf = [0u8; 512];
        while let Ok((_, peer)) = server.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let _ = server.send_to(&response(now, now), peer).await;
        }
    });
    let options = option::parse(&format!(
        r#"{{"ntp":{{"enabled":true,"server":"127.0.0.1",
            "server_port":{port},"interval":"200ms"}}}}"#
    ))
    .unwrap();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    engine.start_ntp().await;
    // First sync plus at least two ticker syncs.
    for _ in 0..50 {
        if requests.load(Ordering::SeqCst) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(requests.load(Ordering::SeqCst) >= 3);
    assert!(!engine.ntp_closed());
    engine.close_ntp();
    assert!(engine.ntp_closed());
    // Idempotent.
    engine.close_ntp();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let settled = requests.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(requests.load(Ordering::SeqCst), settled);
    server_task.abort();
}

#[tokio::test]
async fn close_during_first_sync_aborts_promptly() {
    // First sync against a silent server would otherwise sit
    // in the exchange until its deadline; close_ntp during
    // it must return start_ntp promptly and not spawn the
    // ticker.
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let requests = Arc::new(AtomicU64::new(0));
    let counter = requests.clone();
    let server_task = runtime::spawn_scoped(async move {
        let mut buf = [0u8; 512];
        while server.recv_from(&mut buf).await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
            // Never reply.
        }
    });
    let options = option::parse(&format!(
        r#"{{"ntp":{{"enabled":true,"server":"127.0.0.1",
            "server_port":{port},"interval":"200ms"}}}}"#
    ))
    .unwrap();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    let starter = {
        let engine = engine.clone();
        runtime::spawn_scoped(async move { engine.start_ntp().await })
    };
    for _ in 0..50 {
        if requests.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(requests.load(Ordering::SeqCst), 1, "first sync in flight");
    engine.close_ntp();
    tokio::time::timeout(Duration::from_secs(2), starter)
        .await
        .expect("start_ntp returns promptly after close")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(requests.load(Ordering::SeqCst), 1, "no ticker after close");
    server_task.abort();
}

#[test]
fn detour_provider_dependency_detection() {
    // N3: first sync defers only when the detour can resolve
    // through not-yet-loaded (local/remote) provider nodes.
    let waits = |config: &str| {
        let _host_engine = Engine::new(option::parse(config).unwrap());
        let engine = _host_engine.service_manager().clone();
        engine.ntp_detour_waits_for_providers()
    };
    let remote = r#""providers":[{"type":"remote","tag":"p",
        "url":"http://127.0.0.1:9/sub","update_interval":"-1s"}]"#;
    // Direct detour with an unrelated remote provider: no wait.
    assert!(!waits(&format!(
        r#"{{"ntp":{{"enabled":true,"detour":"direct"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],{remote}}}"#
    )));
    // Provider node tag directly.
    assert!(waits(&format!(
        r#"{{"ntp":{{"enabled":true,"detour":"p/node"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],{remote}}}"#
    )));
    // Selector bound to the remote provider.
    assert!(waits(&format!(
        r#"{{"ntp":{{"enabled":true,"detour":"sel"}},
            "outbounds":[{{"type":"direct","tag":"direct"}},
                         {{"type":"selector","tag":"sel","providers":["p"]}}],
            {remote}}}"#
    )));
    // Leaf whose own detour chain ends in a provider-bound group.
    assert!(waits(&format!(
        r#"{{"ntp":{{"enabled":true,"detour":"leaf"}},
            "outbounds":[{{"type":"socks","tag":"leaf","server":"127.0.0.1",
                           "server_port":1080,"detour":"sel"}},
                         {{"type":"selector","tag":"sel","use_all_providers":true}}],
            {remote}}}"#
    )));
    // Inline providers load at construction: never defer.
    assert!(!waits(
        r#"{"ntp":{"enabled":true,"detour":"sel"},
            "outbounds":[{"type":"selector","tag":"sel","providers":["p"]}],
            "providers":[{"type":"inline","tag":"p","outbounds":[
                {"type":"socks","tag":"node","server":"127.0.0.1","server_port":1080}]}]}"#
    ));
    // No detour: never defer.
    assert!(!waits(&format!(
        r#"{{"ntp":{{"enabled":true}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],{remote}}}"#
    )));
}

#[tokio::test]
async fn first_sync_waits_for_provider_initial_load() {
    // N3: detour is a local-provider node that does not exist
    // during the services stage. start_ntp must not attempt
    // (and fail) the first sync before start_providers; the
    // sync runs right after initial load instead of waiting
    // for the first interval tick (1h here).
    let dir = std::env::temp_dir().join(format!("netlab-ntp-provider-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sub.json");
    std::fs::write(
        &path,
        r#"{"outbounds":[{"type":"socks","tag":"node",
            "server":"127.0.0.1","server_port":9}]}"#,
    )
    .unwrap();
    let config = format!(
        r#"{{"log":{{"disabled":true}},
            "ntp":{{"enabled":true,"server":"127.0.0.1","server_port":123,
                    "interval":"1h","detour":"p/node"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "providers":[{{"type":"local","tag":"p","path":{}}}]}}"#,
        serde_json::to_string(&path.to_string_lossy()).unwrap()
    );
    let _host_engine = Engine::new(option::parse(&config).unwrap());
    let engine = _host_engine.service_manager().clone();
    engine.start_ntp().await;
    // Deferred: no attempt yet (pre-fix this already recorded
    // "unknown outbound: p/node").
    let status = engine.ntp_status();
    assert!(status.last_sync_unix.is_none(), "{status:?}");
    assert!(status.last_error.is_none(), "{status:?}");
    _host_engine.start_providers().await.unwrap();
    assert_eq!(engine.host().provider_nodes("p"), ["p/node"]);
    // The deferred sync now attempts through the loaded node
    // (dead socks server: an error, but not "unknown outbound").
    let mut status = engine.ntp_status();
    for _ in 0..100 {
        if status.last_error.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        status = engine.ntp_status();
    }
    let error = status.last_error.expect("deferred sync attempted");
    assert!(!error.contains("unknown outbound"), "{error}");
    engine.close_ntp();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failed_update_retains_previous_in_memory_certificate() {
    // 84: retained semantics — a failed renewal/update
    // must keep serving the previous in-memory cert.
    let options = option::parse(
        r#"{"certificate_providers":[{"type":"acme","tag":"a",
            "domain":["example.com"]}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let provider = options.certificate_providers[0].clone();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    let transport = engine
        .host()
        .resolve_http_client_direct(&provider.http_client)
        .unwrap();
    let state = ProviderState {
        storage: ProviderStorage::new(&provider),
        options: provider,
        transport,
        current: RwLock::new(None),
        leaf: RwLock::new(None),
        challenge_certs: RwLock::new(HashMap::new()),
        http_tokens: Arc::new(Mutex::new(HashMap::new())),
        listeners_started: Mutex::new(false),
        challenge_admission: Arc::new(tokio::sync::Semaphore::new(32)),
        obtain_lock: tokio::sync::Mutex::new(()),
        ari_renew_at: Mutex::new(None),
    };
    let key_a = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert_a = rcgen::CertificateParams::new(vec!["example.com".to_string()])
        .unwrap()
        .self_signed(&key_a)
        .unwrap();
    state
        .set_current(&cert_a.pem(), &key_a.serialize_pem())
        .unwrap();
    let before = state.current.read().unwrap().clone().unwrap();
    let key_b = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert!(state
        .set_current(&cert_a.pem(), &key_b.serialize_pem())
        .is_err());
    let after = state.current.read().unwrap().clone().unwrap();
    assert!(Arc::ptr_eq(&before, &after));
}

#[tokio::test]
async fn partial_startup_failure_rolls_back_registry() {
    // First provider registers, second fails http_client
    // resolution: the first must not stay resolvable.
    let options = option::parse(
        r#"{"certificate_providers":[
            {"type":"tailscale","tag":"ts","endpoint":"ts-ep"},
            {"type":"acme","tag":"bad","domain":["example.com"],
             "http_client":"missing-client"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let engine = Engine::new(options);
    let scope_id = engine.scope().id();
    let result = engine.service_manager().start_certificate_providers().await;
    assert!(result.is_err(), "{result:?}");
    assert!(tls::cert_provider::lookup_for_scope(scope_id, "ts").is_none());
    assert!(tls::cert_provider::lookup_for_scope(scope_id, "bad").is_none());
}

#[test]
fn resolve_sni_table() {
    use tls::cert_provider::CertProvider as _;
    // 103/104: TLS-ALPN strict SNI, no fallback;
    // default_server_name only without SNI.
    let options = option::parse(
        r#"{"certificate_providers":[{"type":"acme","tag":"a",
            "domain":["example.com","*.example.org"],
            "default_server_name":"default.example.net"}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let provider = options.certificate_providers[0].clone();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    let transport = engine
        .host()
        .resolve_http_client_direct(&provider.http_client)
        .unwrap();
    let state = ProviderState {
        storage: ProviderStorage::new(&provider),
        options: provider,
        transport,
        current: RwLock::new(None),
        leaf: RwLock::new(None),
        challenge_certs: RwLock::new(HashMap::new()),
        http_tokens: Arc::new(Mutex::new(HashMap::new())),
        listeners_started: Mutex::new(false),
        challenge_admission: Arc::new(tokio::sync::Semaphore::new(32)),
        obtain_lock: tokio::sync::Mutex::new(()),
        ari_renew_at: Mutex::new(None),
    };
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["example.com".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    state
        .set_current(&cert.pem(), &key.serialize_pem())
        .unwrap();
    let acme_alpn = vec![b"acme-tls/1".to_vec()];
    // No challenge cert yet: acme-tls/1 never falls back
    // to the managed certificate.
    assert!(state.resolve(Some("example.com"), &acme_alpn).is_none());
    let challenge = tls_alpn_challenge_cert("example.com", "token.thumb").unwrap();
    state
        .challenge_certs
        .write()
        .unwrap()
        .insert("example.com".to_string(), challenge);
    assert!(state.resolve(Some("example.com"), &acme_alpn).is_some());
    assert!(state.resolve(Some("EXAMPLE.COM"), &acme_alpn).is_some());
    assert!(state
        .resolve(Some("other.example.com"), &acme_alpn)
        .is_none());
    assert!(state.resolve(None, &acme_alpn).is_none());
    // Normal ALPN table.
    assert!(state.resolve(None, &[]).is_some());
    assert!(state.resolve(Some(""), &[]).is_some());
    assert!(state.resolve(Some("example.com"), &[]).is_some());
    assert!(state.resolve(Some("www.example.org"), &[]).is_some());
    assert!(state.resolve(Some("default.example.net"), &[]).is_none());
    assert!(state.resolve(Some("unrelated.example"), &[]).is_none());
}

#[test]
fn eab_jws_protocol_shape() {
    // RFC 8555 7.3.4: HS256, protected kid+url, payload
    // is the account public JWK, signature verifies.
    let options = option::parse(
        r#"{"certificate_providers":[{"type":"acme","tag":"a",
            "domain":["example.com"]}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let provider = options.certificate_providers[0].clone();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    let transport = engine
        .host()
        .resolve_http_client_direct(&provider.http_client)
        .unwrap();
    let state = Arc::new(ProviderState {
        storage: ProviderStorage::new(&provider),
        options: provider,
        transport,
        current: RwLock::new(None),
        leaf: RwLock::new(None),
        challenge_certs: RwLock::new(HashMap::new()),
        http_tokens: Arc::new(Mutex::new(HashMap::new())),
        listeners_started: Mutex::new(false),
        challenge_admission: Arc::new(tokio::sync::Semaphore::new(32)),
        obtain_lock: tokio::sync::Mutex::new(()),
        ari_renew_at: Mutex::new(None),
    });
    let client = AcmeClient {
        engine: engine.clone(),
        state,
        directory_url: "https://ca.example/directory".to_string(),
        directory: json!({"newAccount": "https://ca.example/new-account"}),
        nonce: Mutex::new(None),
        account_key: SigningKey::generate(KeyKind::P256).unwrap(),
        account_url: Mutex::new(None),
    };
    let mac_key = b"0123456789abcdef0123456789abcdef";
    let jws = client.eab_jws("kid-1", &b64url(mac_key)).unwrap();
    let protected: Value =
        serde_json::from_slice(&b64_decode(jws["protected"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(protected["alg"], "HS256");
    assert_eq!(protected["kid"], "kid-1");
    assert_eq!(protected["url"], "https://ca.example/new-account");
    let payload: Value =
        serde_json::from_slice(&b64_decode(jws["payload"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(payload["kty"], "EC");
    let signing_input = format!(
        "{}.{}",
        jws["protected"].as_str().unwrap(),
        jws["payload"].as_str().unwrap()
    );
    assert_eq!(
        b64_decode(jws["signature"].as_str().unwrap()).unwrap(),
        hmac_sha256(mac_key, signing_input.as_bytes())
    );
    assert!(client.eab_jws("kid-1", "!!!not-base64!!!").is_err());
}

#[test]
fn validate_issued_rejects_bad_responses() {
    // 85: acceptance before store — wrong SAN, expired,
    // not-yet-valid, mismatched key all rejected.
    let options = option::parse(
        r#"{"certificate_providers":[{"type":"acme","tag":"a",
            "domain":["example.com"]}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let provider = options.certificate_providers[0].clone();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    let transport = engine
        .host()
        .resolve_http_client_direct(&provider.http_client)
        .unwrap();
    let state = ProviderState {
        storage: ProviderStorage::new(&provider),
        options: provider,
        transport,
        current: RwLock::new(None),
        leaf: RwLock::new(None),
        challenge_certs: RwLock::new(HashMap::new()),
        http_tokens: Arc::new(Mutex::new(HashMap::new())),
        listeners_started: Mutex::new(false),
        challenge_admission: Arc::new(tokio::sync::Semaphore::new(32)),
        obtain_lock: tokio::sync::Mutex::new(()),
        ari_renew_at: Mutex::new(None),
    };
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let good = rcgen::CertificateParams::new(vec!["example.com".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    assert!(state
        .validate_issued(&good.pem(), &key.serialize_pem())
        .is_ok());
    let wrong_san = rcgen::CertificateParams::new(vec!["other.example".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    assert!(state
        .validate_issued(&wrong_san.pem(), &key.serialize_pem())
        .is_err());
    // Wildcard SAN covers one label; a single-name SAN
    // must not satisfy a wildcard request (79).
    let mut expired_params =
        rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    expired_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    expired_params.not_after = rcgen::date_time_ymd(2020, 1, 2);
    let expired = expired_params.self_signed(&key).unwrap();
    assert!(state
        .validate_issued(&expired.pem(), &key.serialize_pem())
        .is_err());
    let mut future_params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    future_params.not_before = rcgen::date_time_ymd(2999, 1, 1);
    future_params.not_after = rcgen::date_time_ymd(2999, 1, 2);
    let future = future_params.self_signed(&key).unwrap();
    assert!(state
        .validate_issued(&future.pem(), &key.serialize_pem())
        .is_err());
    let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert!(state
        .validate_issued(&good.pem(), &other_key.serialize_pem())
        .is_err());
}

fn response(rec_unix_secs: i64, xmt_unix_secs: i64) -> [u8; 48] {
    let mut packet = [0u8; 48];
    // Deliberately invalid per RFC 5905 (LI=3, mode=3,
    // stratum=0 kiss-of-death): upstream accepts it.
    packet[0] = 0b11_100_011;
    packet[1] = 0;
    for (at, secs) in [(32, rec_unix_secs), (40, xmt_unix_secs)] {
        let ntp_secs = (secs + 2_208_988_800) as u32;
        packet[at..at + 4].copy_from_slice(&ntp_secs.to_be_bytes());
    }
    packet
}

/// Origin CA wire: CSR + Bearer auth + envelope parsing +
/// issued-certificate matching (service/origin_ca).
#[tokio::test]
async fn origin_ca_obtain_against_mock() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let server_cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .self_signed(&server_key)
        .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(
            server_cert.der().to_vec(),
        )],
        rustls::pki_types::PrivateKeyDer::try_from(server_key.serialize_der()).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_auth = Arc::new(Mutex::new(String::new()));
    {
        let seen_auth = seen_auth.clone();
        let ca_key_pem = ca_key.serialize_pem();
        runtime::spawn_scoped(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let head_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = stream.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            for line in head.lines() {
                if line.to_ascii_lowercase().starts_with("authorization:") {
                    *seen_auth.lock().unwrap() = line.to_string();
                }
            }
            let content_length: usize = head
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse().ok())
                })
                .unwrap_or(0);
            while buf.len() < head_end + content_length {
                let n = stream.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
            }
            let request: Value = serde_json::from_slice(&buf[head_end..]).unwrap();
            assert_eq!(request["hostnames"][0], "example.test");
            assert_eq!(request["request_type"], "origin-ecc");
            assert_eq!(request["requested_validity"], 90);
            let csr =
                rcgen::CertificateSigningRequestParams::from_pem(request["csr"].as_str().unwrap())
                    .unwrap();
            let ca_key = rcgen::KeyPair::from_pem(&ca_key_pem).unwrap();
            let ca = rcgen::CertificateParams::from_ca_cert_pem(&ca_pem)
                .unwrap()
                .self_signed(&ca_key)
                .unwrap();
            let leaf = csr.signed_by(&ca, &ca_key).unwrap();
            let body = json!({
                "success": true,
                "errors": [],
                "result": {"certificate": format!("{}{}", leaf.pem(), ca_pem)},
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
    }
    let options = option::parse(
        r#"{"log":{"disabled":true},
            "certificate_providers":[{
              "type":"cloudflare-origin-ca","tag":"o",
              "domain":["example.test"],"api_token":"test-token",
              "request_type":"origin-ecc","requested_validity":90,
              "http_client":{"version":1,"tls":{"insecure":true}}}],
            "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    )
    .unwrap();
    let provider = options.certificate_providers[0].clone();
    let _host_engine = Engine::new(options);
    let engine = _host_engine.service_manager().clone();
    let transport = engine
        .host()
        .resolve_http_client_direct(&provider.http_client)
        .unwrap();
    let state = Arc::new(ProviderState {
        storage: ProviderStorage::new(&provider),
        options: provider,
        transport,
        current: RwLock::new(None),
        leaf: RwLock::new(None),
        challenge_certs: RwLock::new(HashMap::new()),
        http_tokens: Arc::new(Mutex::new(HashMap::new())),
        listeners_started: Mutex::new(false),
        challenge_admission: Arc::new(tokio::sync::Semaphore::new(32)),
        obtain_lock: tokio::sync::Mutex::new(()),
        ari_renew_at: Mutex::new(None),
    });
    let (cert_pem, key_pem) = origin_ca_obtain_at(
        &engine,
        &state,
        &format!("https://{addr}/client/v4/certificates"),
    )
    .await
    .unwrap();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(key_pem.contains(concat!("BEGIN PRIVATE ", "KEY")));
    assert!(seen_auth.lock().unwrap().contains("Bearer test-token"));
}

// Phase 3g-2: CommandServer ui_* runtime diagnostics
// tests, moved from the former engine ui_runtime unit
// tests; they drive the service manager of a full
// engine (host kept alive alongside).

fn ui_engine(config: &str) -> (Arc<Engine>, Arc<ServiceManager>) {
    let host = Engine::new(option::parse(config).unwrap());
    let manager = host.service_manager().clone();
    (host, manager)
}

fn ui_block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn ui_runtime_dns_transports_query_and_clear() {
    // ui_dns_lookup.go shapes; hosts predefined answers.
    let (_host_engine, engine) = ui_engine(
        r#"{
          "dns": {"servers": [
            {"type": "hosts", "tag": "hosts", "predefined": {"example.com": ["192.0.2.1", "2001:db8::1"]}},
            {"type": "local", "tag": "local"}
          ], "final": "hosts"},
          "outbounds": [{"type": "direct", "tag": "direct"}]
        }"#,
    );
    let transports: Value = serde_json::from_str(&engine.ui_list_dns_transports()).unwrap();
    assert_eq!(transports["transports"][0]["tag"], "hosts");
    assert_eq!(transports["transports"][0]["type"], "hosts");
    assert_eq!(transports["transports"][0]["isDefault"], true);
    assert_eq!(transports["transports"][1]["isDefault"], false);
    let result = ui_block_on(
        engine.ui_query_dns(r#"{"domain":"https://Example.COM/path","recordType":"a"}"#),
    )
    .unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["domain"], "example.com");
    assert_eq!(result["recordType"], "A");
    assert_eq!(result["rcode"], "NOERROR");
    assert_eq!(result["answers"][0]["value"], "192.0.2.1");
    assert_eq!(result["answers"][0]["type"], "A");
    assert!(result["raw"].as_str().unwrap().contains("ANSWER SECTION"));
    // Explicit server + unknown server / record type errors.
    let result =
        ui_block_on(engine.ui_query_dns(r#"{"domain":"example.com","server":"hosts"}"#)).unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["server"], "hosts");
    assert_eq!(result["serverType"], "hosts");
    assert!(
        ui_block_on(engine.ui_query_dns(r#"{"domain":"example.com","server":"nope"}"#))
            .unwrap_err()
            .to_string()
            .contains("DNS server not found")
    );
    assert!(
        ui_block_on(engine.ui_query_dns(r#"{"domain":"example.com","recordType":"BOGUS"}"#))
            .is_err()
    );
    assert!(ui_block_on(engine.ui_query_dns(r#"{"domain":""}"#)).is_err());
    engine.ui_clear_dns_cache();
}

#[test]
fn ui_runtime_route_match_steps_and_default() {
    // ui_route_match.go: first final rule wins, steps list
    // non-terminal actions, default when nothing matches.
    let (_host_engine, engine) = ui_engine(
        r#"{
          "dns": {"servers": [{"type": "local", "tag": "local"}]},
          "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
          "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
            {"type": "selector", "tag": "proxy", "outbounds": ["direct", "block"], "default": "direct"}
          ],
          "route": {"rules": [
            {"domain_suffix": ["example.com"], "action": "route", "outbound": "proxy"},
            {"ip_cidr": ["192.0.2.0/24"], "action": "reject"}
          ], "final": "direct"}
        }"#,
    );
    let result =
        ui_block_on(engine.ui_test_route_match(r#"{"target":"https://www.example.com/"}"#))
            .unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["domain"], "www.example.com");
    assert_eq!(result["port"], 443);
    assert_eq!(result["protocol"], "tls");
    assert_eq!(result["matchedIndex"], 0);
    assert_eq!(result["actionType"], "route");
    assert_eq!(result["outbound"], "proxy");
    assert_eq!(result["outboundType"], "selector");
    assert_eq!(result["outboundChain"][0]["tag"], "proxy");
    assert_eq!(result["outboundChain"][1]["tag"], "direct");
    assert_eq!(result["totalRules"], 2);
    let result = ui_block_on(engine.ui_test_route_match(r#"{"target":"192.0.2.9:8080"}"#)).unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["matchedIndex"], 1);
    assert_eq!(result["actionType"], "reject");
    let result = ui_block_on(engine.ui_test_route_match(r#"{"target":"other.org"}"#)).unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["matchedIndex"], -1);
    assert_eq!(result["actionType"], "default");
    assert_eq!(result["outbound"], "direct");
    assert!(ui_block_on(engine.ui_test_route_match(r#"{"target":""}"#)).is_err());
    assert!(
        ui_block_on(engine.ui_test_route_match(r#"{"target":"x.org","network":"icmp"}"#)).is_err()
    );
}

#[test]
fn ui_runtime_probe_http_loopback_and_tcp() {
    // ui_endpoint_probe.go against a loopback HTTP server
    // through the direct outbound.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 204 No Content\r\nServer: probe-test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            });
        }
    });
    let (_host_engine, engine) = ui_engine(
        r#"{
          "dns": {"servers": [{"type": "local", "tag": "local"}]},
          "outbounds": [{"type": "direct", "tag": "direct"}],
          "route": {"final": "direct"}
        }"#,
    );
    let request = format!(r#"{{"target":"http://127.0.0.1:{}/health"}}"#, addr.port());
    let result = ui_block_on(engine.ui_probe_endpoint(&request)).unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["success"], true, "{result}");
    assert_eq!(result["mode"], "http");
    assert_eq!(result["httpStatus"], 204);
    assert_eq!(result["httpServer"], "probe-test");
    assert_eq!(result["outbound"], "direct");
    let request = format!(r#"{{"target":"127.0.0.1:{}","mode":"tcp"}}"#, addr.port());
    let result = ui_block_on(engine.ui_probe_endpoint(&request)).unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["success"], true, "{result}");
    // Closed port: stage tcp, success false, no error return.
    let request = r#"{"target":"127.0.0.1:1","mode":"tcp","timeoutMs":1000}"#;
    let result = ui_block_on(engine.ui_probe_endpoint(request)).unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(result["success"], false);
    assert_eq!(result["stage"], "tcp");
    assert!(ui_block_on(engine.ui_probe_endpoint(r#"{"target":""}"#)).is_err());
    assert!(
        ui_block_on(engine.ui_probe_endpoint(r#"{"target":"x.org","outbound":"nope"}"#))
            .unwrap_err()
            .to_string()
            .contains("outbound not found")
    );
}
