#[test]
fn batch135_masked_rules_and_dns() {
    let mut o = TunOptions {
        address: vec!["172.19.0.1/24".into(), "fdfe::1/126".into()],
        auto_route: true,
        auto_redirect: true,
        ..Default::default()
    };
    let render = |o: &TunOptions| {
        render_nft(
            o,
            "tun0",
            12345,
            &AutoRedirectContext::default(),
            &Default::default(),
        )
    };
    let rules = render(&o);
    for expected in [
        "meta mark & 0x2025 == 0x2024",
        "ct mark & 0x2027 == 0x2023",
        "ct mark set (ct mark & 0xffffdfd8) | 0x2024",
        "meta l4proto { tcp, udp } th dport 53",
        "dnat ip to 172.19.0.2",
        "dnat ip6 to fdfe::2",
    ] {
        assert!(rules.contains(expected), "{expected}");
    }
    assert!(rules.find("dnat ip to").unwrap() < rules.find("redirect to").unwrap());
    assert_eq!(rules.matches("dnat ip to").count(), 2);
    o.auto_redirect_disable_mark_mode = true;
    let rules = render(&o);
    assert_eq!(rules.matches("dnat ip to").count(), 1);
    assert!(!rules.contains("output_prematch"));
    let masks = MarkMasks::new((7, 3, 11));
    assert_eq!((masks.output, masks.connection), (15, 7));
    for previous in [0u32, 7, 11, 0xffff_ffff, 0xa123_4567] {
        let mark = masks.merge_output(previous, 3);
        assert_eq!(mark & 15, 3);
        assert_eq!(mark & !15, previous & !15);
    }
}
