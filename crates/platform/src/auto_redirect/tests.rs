use super::*;

fn options(json: &str) -> TunOptions {
    let parsed = option::parse(json).unwrap();
    match &parsed.inbounds[0].kind {
        option::InboundKind::Tun(options) => (**options).clone(),
        _ => panic!("tun inbound expected"),
    }
}

#[test]
fn parse_prematch_packets() {
    // IPv4 UDP DNS query.
    let mut packet = vec![0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0];
    packet.extend_from_slice(&[10, 0, 0, 2]);
    packet.extend_from_slice(&[8, 8, 8, 8]);
    packet.extend_from_slice(&12345u16.to_be_bytes());
    packet.extend_from_slice(&53u16.to_be_bytes());
    packet.extend_from_slice(&12u16.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&[1, 2, 3, 4]);
    let parsed = parse_packet(&packet).unwrap();
    assert_eq!(parsed.protocol, 17);
    assert_eq!(parsed.destination.port(), 53);
    assert_eq!(parsed.first_payload, vec![1, 2, 3, 4]);
    // Fragmented / non-echo ICMP rejected.
    packet[6] = 0x20;
    packet[7] = 0x01;
    assert!(parse_packet(&packet).is_none());
}

#[test]
fn verdict_mapping() {
    let packet = ParsedPacket {
        protocol: 6,
        source: "10.0.0.2:1234".parse().unwrap(),
        destination: "10.99.0.2:80".parse().unwrap(),
        first_payload: Vec::new(),
    };
    // Upstream applyVerdict: Bypass/Flow always NF_REPEAT
    // with the mark in both modes (sing-tun
    // nfqueue_linux.go); ACCEPT+mark leaked the first
    // packet on its original route (VM ping DUP).
    assert_eq!(
        verdict_for(Some(&FlowAction::Bypass), &packet, false, 1, 2, 3),
        (NF_REPEAT, Some(2))
    );
    assert_eq!(
        verdict_for(Some(&FlowAction::Bypass), &packet, true, 1, 2, 3),
        (NF_REPEAT, Some(2))
    );
    assert_eq!(
        verdict_for(Some(&FlowAction::Flow), &packet, false, 1, 2, 3),
        (NF_REPEAT, Some(1))
    );
    assert_eq!(
        verdict_for(Some(&FlowAction::Flow), &packet, true, 1, 2, 3),
        (NF_REPEAT, Some(1))
    );
    assert_eq!(
        verdict_for(
            Some(&FlowAction::Reject {
                method: common::RejectMethod::Default,
                no_drop: false
            }),
            &packet,
            false,
            1,
            2,
            3
        ),
        (NF_REPEAT, Some(3))
    );
    assert_eq!(
        verdict_for(Some(&FlowAction::Accept), &packet, false, 1, 2, 3),
        (NF_ACCEPT, None)
    );
    assert_eq!(
        verdict_for(Some(&FlowAction::Accept), &packet, true, 1, 2, 3),
        (NF_ACCEPT, None)
    );
    let udp = ParsedPacket {
        protocol: 17,
        ..ParsedPacket {
            protocol: 17,
            source: packet.source,
            destination: packet.destination,
            first_payload: Vec::new(),
        }
    };
    assert_eq!(
        verdict_for(Some(&FlowAction::Accept), &udp, true, 1, 2, 3),
        (NF_REPEAT, Some(1))
    );
}

#[test]
fn nft_render_mark_and_no_mark() {
    let context = AutoRedirectContext {
        route_include: vec!["203.0.113.0/24".into()],
        bridge_interfaces: vec!["bridge0".into()],
        ..Default::default()
    };
    let options = options(
        r#"{"inbounds":[{"type":"tun","tag":"tun-in",
          "address":["172.19.0.1/24","fdfe::1/126"],"auto_route":true,
          "auto_redirect":true,"route_address_set":["geo"],
          "include_mac_address":["aa:bb:cc:dd:ee:ff"],
          "exclude_uid":[1000],"exclude_mptcp":true,
          "loopback_address":["192.0.2.99"]}],
          "outbounds":[{"type":"direct","tag":"direct"}]}"#,
    );
    let rendered = render_nft(
        &options,
        "sbtun0",
        12345,
        &context,
        &(vec!["10.99.0.1/24".into()], Vec::new()),
    );
    for needle in [
        "set inet4_route_address_set",
        "203.0.113.0/24",
        "chain prerouting_prematch",
        "chain output_prematch",
        "queue num 100 bypass",
        "ether saddr != { aa:bb:cc:dd:ee:ff }",
        "meta skuid { 1000 }",
        "tcp option mptcp exists return",
        "iifname \"bridge0\" return",
        "dnat ip to 172.19.0.2",
        "redirect to :12345",
        "inet4_loopback_address_set",
    ] {
        assert!(rendered.contains(needle), "missing {needle}:\n{rendered}");
    }
    let mut no_mark = options.clone();
    no_mark.auto_redirect_disable_mark_mode = true;
    let rendered = render_nft(
        &no_mark,
        "sbtun0",
        12345,
        &context,
        &(Vec::new(), Vec::new()),
    );
    assert!(!rendered.contains("output_prematch"), "{rendered}");
    assert!(!rendered.contains("prerouting_mark"), "{rendered}");
    assert!(
        rendered.contains("oifname \"sbtun0\" meta l4proto tcp"),
        "{rendered}"
    );
    assert_eq!(rendered.matches("queue num").count(), 1, "{rendered}");
}

#[test]
fn address_filter_include_exclude() {
    let addresses = RouteAddresses {
        include: vec!["10.0.0.0/8".into()],
        exclude: vec!["10.99.0.0/24".into()],
        has_include: true,
        has_exclude: true,
    };
    let filter = AddressFilter::build(&addresses);
    assert!(filter.allow("10.1.2.3".parse().unwrap()));
    assert!(!filter.allow("10.99.0.2".parse().unwrap()));
    assert!(!filter.allow("192.168.1.1".parse().unwrap()));
    assert!(!filter.allow("fd99::2".parse().unwrap()));
}
