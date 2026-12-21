use super::*;

#[test]
fn nacl_box_matches_go_vector() {
    // Vector generated with Go golang.org/x/crypto/nacl/box
    // Seal: alice private key, bob public key (the RFC 7748
    // example keys), fixed nonce, message {"version":2}.
    let alice_private =
        hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
    let bob_public =
        hex_decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f").unwrap();
    let nonce = hex_decode("696e697469616c697a696e67206e6f6e636520666f722063").unwrap();
    let sealed = nacl_box_seal(
        bob_public.as_slice().try_into().unwrap(),
        alice_private.as_slice().try_into().unwrap(),
        nonce.as_slice().try_into().unwrap(),
        br#"{"version":2}"#,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&sealed),
        "99027b1f2eabe5be51eab6e1e3c7aa6b8c0c7b0a730407657970fb0f9d"
    );
}

#[test]
fn derp_frame_layout() {
    // derp.go: type byte + BE u32 length; FrameServerKey
    // payload is the 8-byte magic + 32-byte public key.
    let frame = derp_encode_frame(derp_frame::SERVER_KEY, &DERP_MAGIC);
    assert_eq!(frame[0], 0x01);
    assert_eq!(&frame[1..5], &[0, 0, 0, 8]);
    assert_eq!(&frame[5..], b"DERP\xf0\x9f\x94\x91");
}

#[test]
fn stun_binding_response_layout() {
    // RFC 5389: type 0x0101, cookie, transaction echo,
    // XOR-MAPPED-ADDRESS 192.0.2.1:1234 ->
    // port 1234^0x2112=0x25c0, ip ^0x2112a442.
    let mut request = vec![0u8; 20];
    request[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    request[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    request[8..20].copy_from_slice(&[7u8; 12]);
    let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();
    let response = stun_binding_response(&request, source).unwrap();
    assert_eq!(&response[0..2], &[0x01, 0x01]);
    assert_eq!(&response[2..4], &[0, 12]);
    assert_eq!(&response[8..20], &[7u8; 12]);
    assert_eq!(&response[20..24], &[0x00, 0x20, 0x00, 0x08]);
    assert_eq!(&response[24..28], &[0, 0x01, 0x25, 0xc0]);
    let ip = u32::from_be_bytes(response[28..32].try_into().unwrap());
    assert_eq!(ip, u32::from_be_bytes([192, 0, 2, 1]) ^ 0x2112_a442);
}

#[test]
fn usbip_device_layout() {
    // sing-usbip protocol.go DeviceInfoTruncated: 312 bytes.
    let device = UsbDeviceInfo {
        path: "/sys/bus/usb/devices/1-2".into(),
        bus_id: "1-2".into(),
        bus_num: 1,
        dev_num: 2,
        speed: 3,
        vendor_id: 0x1234,
        product_id: 0x5678,
        bcd_device: 0x0100,
        device_class: 0,
        device_sub_class: 0,
        device_protocol: 0,
        configuration_value: 1,
        num_configurations: 1,
        interfaces: vec![(3, 1, 1)],
    };
    let encoded = usbip_encode_device(&device);
    assert_eq!(encoded.len(), 312);
    assert_eq!(&encoded[256..259], b"1-2");
    assert_eq!(&encoded[288..292], &[0, 0, 0, 1]);
    assert_eq!(&encoded[300..302], &[0x12, 0x34]);
    assert_eq!(&encoded[302..304], &[0x56, 0x78]);
    assert_eq!(encoded[311], 1);
    let header = usbip_header(USBIP_OP_REP_DEVLIST, 0);
    assert_eq!(header, [0x01, 0x11, 0x00, 0x05, 0, 0, 0, 0]);
}

#[test]
fn grpc_web_frame_layout() {
    // gRPC-Web: 1 flag byte + BE u32 length; trailer flag
    // 0x80 (service/api/web_bridge.go).
    let frame = grpc_web_frame(b"abc", false);
    assert_eq!(frame, vec![0x00, 0, 0, 0, 3, b'a', b'b', b'c']);
    let trailer = grpc_web_frame(b"grpc-status: 0\r\n", true);
    assert_eq!(trailer[0], 0x80);
    assert_eq!(grpc_web_unframe(&frame).unwrap(), b"abc");
}
#[test]
fn ccm_pricing_and_cost() {
    // service/ccm/service_usage.go pricing tables.
    let stats = UsageStats {
        input_tokens: 1_000_000,
        output_tokens: 1_000_000,
        ..Default::default()
    };
    // opus-4-6 standard 5+25, premium context 10+37.5.
    assert_eq!(ccm_cost(&stats, "claude-opus-4-6", 200_000), 30.0);
    assert_eq!(ccm_cost(&stats, "claude-opus-4-6", 1_000_000), 47.5);
    // Unknown model falls back to sonnet-4 standard 3+15.
    assert_eq!(ccm_cost(&stats, "unknown-model", 200_000), 18.0);
    // Cache creation TTL split pricing (5m 3.75 / 1h 6).
    let cache_stats = UsageStats {
        cache_creation_5m_input_tokens: 1_000_000,
        cache_creation_1h_input_tokens: 1_000_000,
        ..Default::default()
    };
    assert_eq!(ccm_cost(&cache_stats, "claude-sonnet-4-5", 200_000), 9.75);
    assert_eq!(
        ccm_detect_context_window("context-1m-2025-08-07", 200_001),
        1_000_000
    );
    assert_eq!(
        ccm_detect_context_window("context-1m-2025-08-07", 200_000),
        200_000
    );
    assert_eq!(ccm_detect_context_window("", 300_000), 200_000);
}

#[test]
fn ocm_pricing_tiers_and_context() {
    let stats = UsageStats {
        input_tokens: 1_000_000,
        output_tokens: 1_000_000,
        cached_tokens: 1_000_000,
        ..Default::default()
    };
    // gpt-5.2 standard: regular input 0 (all cached):
    // 14 + 0.175 -> 14.18 after rounding.
    assert_eq!(ocm_cost(&stats, "gpt-5.2", "default", 272_000), 14.18);
    // flex gpt-5.2 pricing differs from standard.
    assert_ne!(
        ocm_cost(&stats, "gpt-5.2", "flex", 272_000),
        ocm_cost(&stats, "gpt-5.2", "default", 272_000)
    );
    // Unknown model -> gpt-4o pricing; scale -> default tier.
    assert_eq!(ocm_normalize_service_tier("scale"), "default");
    assert_eq!(ocm_normalize_service_tier(" Priority "), "priority");
    // Premium context only for families with premium pricing.
    assert_eq!(
        ocm_detect_context_window("gpt-5.4", "default", 300_000),
        1_050_000
    );
    // gpt-5.2 normalizes to gpt-5.4 (normalizeGPT5Model),
    // which has premium pricing.
    assert_eq!(
        ocm_detect_context_window("gpt-5.2", "default", 300_000),
        1_050_000
    );
    assert_eq!(
        ocm_detect_context_window("gpt-4o", "default", 300_000),
        272_000
    );
    assert_eq!(
        ocm_detect_context_window("gpt-5.4", "default", 272_000),
        272_000
    );
    // normalizeGPT5Model fallback for future gpt-5.x names.
    assert_eq!(ocm_normalize_gpt5_model("gpt-5.9-codex"), "gpt-5.3-codex");
    assert_eq!(ocm_normalize_gpt5_model("gpt-4o"), "gpt-4o");
}

#[tokio::test]
async fn usage_tracker_save_load_roundtrip() {
    let dir = std::env::temp_dir().join(format!("singbox-rust-usage-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("usages.json");
    let tracker = UsageTracker::load("ccm", path.to_str().unwrap(), None, String::new()).unwrap();
    tracker.add_usage(
        "claude-sonnet-4-5",
        "",
        200_000,
        1_700_000_000,
        "alice",
        UsageStats {
            messages_count: 2,
            input_tokens: 1000,
            output_tokens: 500,
            cache_read_input_tokens: 100,
            cache_creation_5m_input_tokens: 50,
            ..Default::default()
        },
    );
    // First save is immediate (async); poll for the file.
    let mut text = String::new();
    for _ in 0..50 {
        if let Ok(content) = std::fs::read_to_string(&path) {
            text = content;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["combinations"][0]["model"], "claude-sonnet-4-5");
    assert_eq!(value["combinations"][0]["week_start_unix"], 1_700_000_000);
    assert_eq!(value["combinations"][0]["total"]["request_count"], 1);
    assert_eq!(value["combinations"][0]["total"]["messages_count"], 2);
    // cache_creation filled from the 5m split.
    assert_eq!(
        value["combinations"][0]["total"]["cache_creation_input_tokens"],
        50
    );
    assert_eq!(
        value["combinations"][0]["by_user"]["alice"]["input_tokens"],
        1000
    );
    assert!(value["costs"]["by_week"].is_object());
    assert!(value["costs"]["by_user_and_week"]["alice"].is_object());
    // Reload and add again: same combination accumulates.
    let tracker = UsageTracker::load("ccm", path.to_str().unwrap(), None, String::new()).unwrap();
    tracker.add_usage(
        "claude-sonnet-4-5",
        "",
        200_000,
        1_700_000_000,
        "alice",
        UsageStats {
            input_tokens: 1000,
            ..Default::default()
        },
    );
    tracker.save().unwrap();
    let value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(value["combinations"].as_array().unwrap().len(), 1);
    assert_eq!(value["combinations"][0]["total"]["request_count"], 2);
    assert_eq!(value["combinations"][0]["total"]["input_tokens"], 2000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ws_frame_masked_roundtrip() {
    let payload = b"hello websocket";
    let encoded = ws_encode_frame(2, payload, true);
    let mut buffered = encoded;
    let mut reader = tokio::io::empty();
    let frame = ws_read_frame(&mut reader, &mut buffered, 1024)
        .await
        .unwrap();
    assert!(frame.fin);
    assert_eq!(frame.opcode, 2);
    assert_eq!(frame.payload, payload);
    // Oversized payload rejected.
    let encoded = ws_encode_frame(2, payload, false);
    let mut buffered = encoded;
    assert!(ws_read_frame(&mut reader, &mut buffered, 4).await.is_none());
}
#[test]
fn oom_timer_thresholds_and_reset_suppression() {
    let mib = 1024 * 1024;
    let mut timer = OomTimer::new(
        100 * mib,
        None,
        Duration::from_millis(100),
        Duration::from_secs(10),
    );
    // Default margin 5MiB: trigger 95, armed 90, resume 80.
    assert_eq!(timer.limit_thresholds(), (95 * mib, 90 * mib, 80 * mib));
    let now = Instant::now();
    let decision = timer.poll(85 * mib, None, now);
    assert_eq!(decision.state, 0);
    assert!(!decision.triggered);
    // Slow growth so the rate trigger stays quiet.
    let decision = timer.poll(92 * mib, None, now + Duration::from_secs(5));
    assert_eq!(decision.state, 1);
    assert!(!decision.triggered);
    let decision = timer.poll(96 * mib, None, now + Duration::from_secs(10));
    assert_eq!(decision.state, 2);
    assert!(decision.triggered);
    // Still above trigger but reset suppressed until usage
    // rises trigger-armed (5MiB) above the best since reset.
    let decision = timer.poll(97 * mib, None, now + Duration::from_secs(11));
    assert_eq!(decision.state, 2);
    assert!(!decision.triggered);
    let decision = timer.poll(102 * mib, None, now + Duration::from_secs(12));
    assert!(decision.triggered);
}

#[test]
fn oom_timer_available_thresholds_and_rate_trigger() {
    let mib = 1024 * 1024;
    let timer = OomTimer::new(0, None, Duration::from_millis(100), Duration::from_secs(10));
    // usage/4 clamped to [32MiB, 128MiB].
    assert_eq!(
        timer.available_thresholds(64 * mib),
        (32 * mib, 64 * mib, 128 * mib)
    );
    assert_eq!(
        timer.available_thresholds(1024 * mib),
        (128 * mib, 256 * mib, 512 * mib)
    );
    // Growth-rate trigger: baseline 50MiB, 100ms later
    // 94MiB with limit 100MiB -> hits limit in ~14ms.
    let mut timer = OomTimer::new(
        100 * mib,
        None,
        Duration::from_millis(100),
        Duration::from_secs(10),
    );
    let now = Instant::now();
    timer.poll(50 * mib, None, now);
    let decision = timer.poll(94 * mib, None, now + Duration::from_millis(100));
    assert!(decision.triggered);
    assert!(decision.rate_triggered);
}

#[test]
fn dbus_message_roundtrip() {
    let body = vec![
        DbusValue::Int32(3),
        DbusValue::Str("example.test".into()),
        DbusValue::Uint64(42),
        DbusValue::Array(vec![DbusValue::Struct(vec![
            DbusValue::Int32(1),
            DbusValue::Int32(2),
            dbus_bytes_value(&[192, 0, 2, 1]),
        ])]),
    ];
    let encoded = dbus_encode_message(
        1,
        7,
        &[
            (
                1,
                "o",
                DbusValue::ObjectPath("/org/freedesktop/resolve1".into()),
            ),
            (
                2,
                "s",
                DbusValue::Str("org.freedesktop.resolve1.Manager".into()),
            ),
            (3, "s", DbusValue::Str("ResolveHostname".into())),
            (6, "s", DbusValue::Str("org.freedesktop.resolve1".into())),
        ],
        "ista(iiay)",
        &body,
    );
    let (message, consumed) = dbus_decode_message(&encoded)
        .expect("complete message")
        .unwrap_or_else(|e| panic!("decode failed: {e}; encoded={encoded:02x?}"));
    assert_eq!(consumed, encoded.len());
    assert_eq!(message.member, "ResolveHostname");
    assert_eq!(message.signature, "ista(iiay)");
    assert_eq!(message.body, body);
    // Truncated input waits for more.
    assert!(dbus_decode_message(&encoded[..10]).is_none());
}

#[test]
fn vhci_status_parse() {
    let status = "hub port sta spd dev sockfd local_busid\n\
                  hs 0 2 3 00020001 5 1-2\n\
                  hs 1 1 0 00000000 0 0-0\n";
    assert_eq!(vhci_free_port(status), Some(1));
    assert_eq!(vhci_free_port("hub port sta\n"), None);
}

#[test]
fn rfc3339_roundtrip() {
    assert_eq!(rfc3339_to_unix("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
    let unix = rfc3339_to_unix("2026-12-19T22:00:00+08:00").unwrap();
    assert_eq!(unix_to_rfc3339(unix), "2026-12-19T14:00:00Z");
}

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
    let engine = Engine::new(options);
    for tag in ["oc", "ovpn", "ike"] {
        engine.endpoint_status.lock().unwrap().insert(
            tag.to_string(),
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

#[test]
fn nq_config_url_and_validation() {
    assert_eq!(nq_resolve_config_url(""), NQ_DEFAULT_CONFIG_URL);
    assert_eq!(
        nq_resolve_config_url("example.com"),
        "https://example.com/.well-known/nq"
    );
    assert_eq!(
        nq_resolve_config_url("https://example.com"),
        "https://example.com/.well-known/nq"
    );
    assert_eq!(
        nq_resolve_config_url("https://example.com/config"),
        "https://example.com/config"
    );
    let config = serde_json::json!({
        "version": 1,
        "test_endpoint": " 192.0.2.1:8443 ",
        "urls": {
            "small_https_download_url": "https://mensura.example/small",
            "large_download_url": "https://mensura.example/large",
            "https_upload_url": "https://mensura.example/upload"
        }
    });
    let resolved = nq_validate_config(&config).unwrap();
    assert_eq!(resolved.connect_endpoint, "192.0.2.1:8443");
    assert_eq!(
        nq_rewrite_dial_address(&resolved.small_url, &resolved.connect_endpoint),
        ("192.0.2.1".to_string(), 8443)
    );
    assert_eq!(
        nq_rewrite_dial_address(&resolved.small_url, "192.0.2.2"),
        ("192.0.2.2".to_string(), 443)
    );
    let bad_version = serde_json::json!({"version": 2, "urls": {}});
    assert_eq!(
        nq_validate_config(&bad_version).unwrap_err(),
        "unsupported config version: 2"
    );
    let mixed_hosts = serde_json::json!({
        "version": 1,
        "urls": {
            "small_https_download_url": "https://a.example/small",
            "large_https_download_url": "https://b.example/large",
            "https_upload_url": "https://a.example/upload"
        }
    });
    assert_eq!(
        nq_validate_config(&mixed_hosts).unwrap_err(),
        "config URLs must use the same host"
    );
    let missing = serde_json::json!({"version": 1, "urls": {}});
    assert_eq!(
        nq_validate_config(&missing).unwrap_err(),
        "config missing required URL: small_download_url"
    );
}

#[test]
fn nq_stability_rpm_and_probe_interval() {
    // stabilityTracker window 4 / tolerance 5%.
    let mut tracker = NqStabilityTracker::new();
    assert_eq!(tracker.accuracy(), 0);
    for _ in 0..3 {
        assert!(!tracker.add(100.0));
    }
    assert!(tracker.add(100.0), "constant series is stable");
    assert_eq!(tracker.accuracy(), 2);
    let mut tracker = NqStabilityTracker::new();
    for value in [100.0, 200.0, 100.0, 200.0] {
        tracker.add(value);
    }
    assert!(tracker.ready() && !tracker.stable());
    assert_eq!(tracker.accuracy(), 1);
    assert!(!tracker.add(0.0), "non-positive rejected");
    assert!(!tracker.add(f64::NAN));

    // upperTrimmedMean trim 5%: 20 samples drop the top 1.
    let values: Vec<f64> = (1..=20).map(|value| value as f64).collect();
    assert_eq!(nq_upper_trimmed_mean(&values, 5), 10.0);
    assert_eq!(nq_upper_trimmed_mean(&[], 5), 0.0);

    // calculateRPM: foreign mean (10 tcp, 20 tls, 30
    // httpFirst) = 20ms -> 3000; loaded 40ms -> 1500;
    // average 2250.
    let round = NqProbeRound {
        interval: 0,
        tcp: Duration::from_millis(10),
        tls: Duration::from_millis(20),
        http_first: Duration::from_millis(30),
        http_loaded: Duration::from_millis(40),
    };
    assert_eq!(round.responsiveness_latency(), 30.0);
    assert_eq!(nq_calculate_rpm(&[round; 4]), 2250);
    assert_eq!(nq_calculate_rpm(&[]), 0);

    // probeInterval: 100/s floor, capacity cap 5%.
    assert_eq!(nq_probe_interval(0, 1024), Duration::from_millis(10));
    // 2*1000 bytes/round at 5% of 1.6Mbps: 16000 bits /
    // 80000 bps = 0.2s.
    assert_eq!(
        nq_probe_interval(1_600_000, 1000),
        Duration::from_millis(200)
    );
    assert_eq!(
        nq_split_runtime_budget(Duration::from_secs(21), 2),
        (Duration::from_millis(10500), Duration::from_millis(10500))
    );
}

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
    let engine = Arc::new(Engine::new(
        option::parse(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap(),
    ));
    let mut request = Vec::new();
    proto_wire::string(&mut request, 1, &format!("http://{mock_addr}/config"));
    proto_wire::string(&mut request, 2, "direct");
    proto_wire::boolean(&mut request, 3, true);
    proto_wire::int32(&mut request, 4, 2);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    let task = common::spawn_scoped({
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

#[test]
fn dbus_resolved_properties_roundtrip() {
    // resolve1 Manager GetAll reply shape: a{sv} with
    // DNSEx a(iayqs), Domains a(isb), DNSOverTLS s. The
    // local resolved client parses exactly this.
    let dict = DbusValue::Array(vec![
        DbusValue::DictEntry(
            Box::new(DbusValue::Str("DNSEx".into())),
            Box::new(DbusValue::Variant(
                "a(iayqs)".into(),
                Box::new(DbusValue::Array(vec![DbusValue::Struct(vec![
                    DbusValue::Int32(1),
                    DbusValue::Array(vec![
                        DbusValue::Byte(127),
                        DbusValue::Byte(0),
                        DbusValue::Byte(0),
                        DbusValue::Byte(1),
                    ]),
                    DbusValue::Uint16(5353),
                    DbusValue::Str("dns.example".into()),
                ])])),
            )),
        ),
        DbusValue::DictEntry(
            Box::new(DbusValue::Str("Domains".into())),
            Box::new(DbusValue::Variant(
                "a(isb)".into(),
                Box::new(DbusValue::Array(vec![DbusValue::Struct(vec![
                    DbusValue::Int32(1),
                    DbusValue::Str("example".into()),
                    DbusValue::Bool(true),
                ])])),
            )),
        ),
        DbusValue::DictEntry(
            Box::new(DbusValue::Str("DNSOverTLS".into())),
            Box::new(DbusValue::Variant(
                "s".into(),
                Box::new(DbusValue::Str("opportunistic".into())),
            )),
        ),
    ]);
    let encoded = dbus_encode_message(
        2,
        99,
        &[(5, "u", DbusValue::Uint32(3))],
        "a{sv}",
        std::slice::from_ref(&dict),
    );
    let (message, consumed) = dbus_decode_message(&encoded).unwrap().unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(message.reply_serial, 3);
    assert_eq!(message.body, vec![dict]);
}
