use adapter::DialContext;
use engine::Engine;

#[tokio::test]
async fn batch112_endpoint_control_and_packet() {
    let config = r#"{"outbounds":[{"type":"direct","tag":"plain"},{"type":"block","tag":"deny"},{"type":"selector","tag":"via","outbounds":["deny"]}]}"#;
    option::check_fragment(config).unwrap();
    let e = Engine::new(option::parse(config).unwrap());
    assert!(e.construction_error().is_none());
    let target = common::Target {
        host: "127.0.0.1".into(),
        port: 9,
        network: "tcp".into(),
        inbound: "ts".into(),
        meta: Default::default(),
    };
    for (tag, message) in [
        ("via", "blocked by block outbound"),
        ("absent", "outbound detour not found: absent"),
        ("plain", "detour to an empty direct outbound makes no sense"),
    ] {
        let error = e
            .dial_resolved_server(Some(tag), None, &target)
            .await
            .err()
            .expect("must not bypass the underlay");
        assert_eq!(error.to_string(), message);
        let dst = common::UdpAddr::new("127.0.0.1", 9);
        let packet = e.listen_packet_detour(tag, &dst, "wg").await;
        assert_eq!(
            packet
                .err()
                .expect("must not open a direct socket")
                .to_string(),
            message
        );
    }
}

#[tokio::test]
async fn batch112_endpoint_selected_direct_is_not_empty_named_direct() {
    let config = r#"{"outbounds":[{"type":"direct","tag":"plain"},{"type":"selector","tag":"via","outbounds":["plain"]}]}"#;
    let e = Engine::new(option::parse(config).unwrap());
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let target = common::Target {
        host: "127.0.0.1".into(),
        port: addr.port(),
        network: "tcp".into(),
        inbound: "ts".into(),
        meta: Default::default(),
    };
    let _control = e
        .dial_resolved_server(Some("via"), None, &target)
        .await
        .unwrap();
    let (_, peer) = server.accept().await.unwrap();
    assert!(peer.ip().is_loopback());
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = common::UdpAddr::new("127.0.0.1", receiver.local_addr().unwrap().port());
    let conn = e.listen_packet_detour("via", &dst, "wg").await.unwrap();
    conn.send_to(b"synthetic", &dst).await.unwrap();
    let mut buf = [0; 16];
    let (n, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        receiver.recv_from(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(peer.ip().is_loopback());
    assert_eq!(&buf[..n], b"synthetic");
}

#[tokio::test]
async fn batch112_wireguard_start_reaches_underlay_before_traffic() {
    // Fixed byte arrays are format placeholders. No handshake should start.
    for (tag, reason) in [
        ("plain", "detour to an empty direct outbound makes no sense"),
        ("via", "blocked by block outbound"),
    ] {
        let config=serde_json::json!({
            "outbounds":[{"type":"direct","tag":"plain"},{"type":"selector","tag":"via","outbounds":["deny"]},{"type":"block","tag":"deny"}],
            "endpoints":[{"type":"wireguard","tag":"wg","address":["192.0.2.2/32"],"detour":tag,
                "private_key":common::util::base64_encode(&[1;32]),
                "peers":[{"address":"127.0.0.1","port":9,"public_key":common::util::base64_encode(&[2;32])}]}]
        }).to_string();
        option::check_fragment(&config).unwrap();
        let e = Engine::new(option::parse(&config).unwrap());
        assert_eq!(e.construction_error(), None);
        let err = e
            .start_endpoints()
            .await
            .expect_err("underlay must fail before peer traffic");
        assert!(err.to_string().contains(reason), "{err}");
        e.close_endpoints().await;
    }
}
