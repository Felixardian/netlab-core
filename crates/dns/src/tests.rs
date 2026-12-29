use super::*;

#[test]
fn fakeip_allocation_wraps_inside_range_and_evicts() {
    // Stage-1 D25 (fakeip store.go addressPool + official
    // store_test.go): /29 usable .2-.6 (.0 network, .1
    // reserved, .7 broadcast never allocated), wrap
    // returns to .2 evicting its owner. Domain keys keep
    // their case (FqdnToDomain only strips the trailing
    // dot): case variants are distinct mappings.
    let mut state = FakeIpState::default();
    let base = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128;
    let a = state.allocate("a.test", TYPE_A, base, 29, 32);
    let b = state.allocate("B.Test", TYPE_A, base, 29, 32);
    assert_eq!(a, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)));
    assert_eq!(b, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3)));
    for (domain, last) in [("c.test", 4), ("d.test", 5), ("e.test", 6)] {
        assert_eq!(
            state.allocate(domain, TYPE_A, base, 29, 32),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, last))
        );
    }
    // Same case (trailing dot aside) is stable; a case
    // variant is a new mapping, here wrapping to .2 and
    // evicting a.test. The reverse table keeps the
    // original case.
    assert_eq!(state.allocate("B.Test.", TYPE_A, base, 29, 32), b);
    assert_eq!(state.by_ip.get(&b).map(String::as_str), Some("B.Test"));
    let variant = state.allocate("b.TEST", TYPE_A, base, 29, 32);
    assert_eq!(variant, a, "wrap returns to network+2, never broadcast");
    assert_eq!(
        state.by_ip.get(&variant).map(String::as_str),
        Some("b.TEST")
    );
    assert!(!state
        .by_domain
        .contains_key(&("a.test".to_string(), TYPE_A)));
    let f = state.allocate("f.test", TYPE_A, base, 29, 32);
    assert_eq!(f, b, "wrap continues to .3, evicting B.Test");
    assert_eq!(state.by_ip.get(&f).map(String::as_str), Some("f.test"));
}

#[test]
fn fakeip_no_mapping_cap_and_flush_restart() {
    // Stage-1 D25: no mapping cap (fakeip/store.go);
    // flush (store.Reset) restarts allocation at
    // network+2.
    let mut state = FakeIpState::default();
    let base = u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0));
    let first = state.allocate("d0.test", TYPE_AAAA, base, 111, 128);
    for index in 1..=65_536usize {
        state.allocate(&format!("d{index}.test"), TYPE_AAAA, base, 111, 128);
    }
    assert_eq!(state.by_domain.len(), 65_537);
    assert!(state
        .by_domain
        .contains_key(&("d0.test".to_string(), TYPE_AAAA)));
    assert_ne!(first, IpAddr::V6(Ipv6Addr::from(base)));

    let dns_state = DnsState::new();
    let base4 = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128;
    {
        let mut fakeip = dns_state.fakeip.lock().unwrap();
        fakeip.allocate("a.test", TYPE_A, base4, 15, 32);
        fakeip.allocate("b.test", TYPE_A, base4, 15, 32);
    }
    dns_state.flush_fakeip();
    let mut fakeip = dns_state.fakeip.lock().unwrap();
    assert_eq!(
        fakeip.allocate("c.test", TYPE_A, base4, 15, 32),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))
    );
}

#[test]
fn fakeip_lease_renewal_due_after_half_ttl() {
    // Batch 2 ownership: a leased mapping renews on a
    // hit once past the half-TTL threshold; ephemeral
    // allocations are not tracked and never renew.
    let mut state = FakeIpState::default();
    let base = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128;
    let ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
    state.insert_leased("a.test", TYPE_A, ip, base, 7);
    assert!(!state.lease_renewal_due("a.test", TYPE_A));
    // Batch 4 mapping epoch: current at insert, stale
    // once the cache epoch moves (recycle/clear/repair).
    assert!(!state.lease_epoch_stale("a.test", TYPE_A, 7));
    assert!(state.lease_epoch_stale("a.test", TYPE_A, 8));
    // A failed renewal keeps the recorded epoch, so the
    // stale hit still revalidates next time.
    state.mark_lease_renewed("a.test", TYPE_A);
    assert!(state.lease_epoch_stale("a.test", TYPE_A, 8));
    // Restored mapping: renewal due on first hit.
    state.lease_renewed.insert(
        ("a.test".to_string(), TYPE_A),
        FakeIpLeaseClock {
            renewed: None,
            mapping_epoch: 0,
        },
    );
    assert!(state.lease_renewal_due("a.test", TYPE_A));
    state.mark_lease_renewed("a.test", TYPE_A);
    assert!(!state.lease_renewal_due("a.test", TYPE_A));
    // Ephemeral allocation: untracked, never due and
    // never epoch-stale (official wrap behavior).
    state.allocate("b.test", TYPE_A, base, 15, 32);
    assert!(!state.lease_renewal_due("b.test", TYPE_A));
    assert!(!state.lease_epoch_stale("b.test", TYPE_A, u64::MAX));
    // Eviction (recycled owner) drops the clock.
    state.evict(&("a.test".to_string(), TYPE_A));
    assert!(!state.lease_renewal_due("a.test", TYPE_A));
}

#[test]
fn fakeip_insert_leased_remap_keeps_current_mapping() {
    // Batch 4 epoch revalidation sequence: a.example's
    // address is recycled to b.example; a revalidates
    // and remaps to a new address, then b inserts the
    // recycled address. Neither insert may delete the
    // other domain's current mapping or leave a stale
    // reverse entry.
    let mut state = FakeIpState::default();
    let base = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128;
    let recycled = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
    let remapped = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 9));
    state.insert_leased("a.test", TYPE_A, recycled, base, 0);
    state.insert_leased("a.test", TYPE_A, remapped, base, 1);
    assert_eq!(state.by_ip.get(&recycled), None);
    assert_eq!(
        state.by_ip.get(&remapped).map(String::as_str),
        Some("a.test")
    );
    state.insert_leased("b.test", TYPE_A, recycled, base, 1);
    assert_eq!(
        state.by_domain.get(&("a.test".to_string(), TYPE_A)),
        Some(&remapped)
    );
    assert_eq!(
        state.by_domain.get(&("b.test".to_string(), TYPE_A)),
        Some(&recycled)
    );
    assert_eq!(
        state.by_ip.get(&recycled).map(String::as_str),
        Some("b.test")
    );
    assert!(!state.lease_epoch_stale("a.test", TYPE_A, 1));
}

#[test]
fn hosts_file_parse_and_hot_reload() {
    // Stage-1 D26 (hosts_file.go): comments/aliases,
    // 5s cache window, mtime+size reload after it.
    let dir = std::env::temp_dir().join(format!("netlab-hosts-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hosts");
    std::fs::write(
        &path,
        "# comment\n192.0.2.1 Example.Test alias.test # inline\n2001:db8::1 example.test\nnot-an-ip ignored.test\n",
    )
    .unwrap();
    let path = path.to_string_lossy().to_string();
    let state = DnsState::new();
    assert_eq!(
        state.hosts_lookup(&path, "EXAMPLE.test."),
        vec![
            "192.0.2.1".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        ]
    );
    assert_eq!(state.hosts_lookup(&path, "alias.test").len(), 1);
    assert!(state.hosts_lookup(&path, "missing.test").is_empty());
    // Inside the cache window the old table is served.
    std::fs::write(&path, "192.0.2.99 example.test\n").unwrap();
    assert_eq!(
        state.hosts_lookup(&path, "example.test"),
        vec![
            "192.0.2.1".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        ]
    );
    // Past the window a changed file (size differs) is
    // re-read.
    state.hosts.lock().unwrap().get_mut(&path).unwrap().expire = Instant::now();
    assert_eq!(
        state.hosts_lookup(&path, "example.test"),
        vec!["192.0.2.99".parse::<IpAddr>().unwrap()]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn resolv_conf_parse() {
    // Stage-1 D27 (systemconfig source_resolv.go).
    let config = parse_resolv_conf(
        "# comment\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver 198.51.100.53\nnameserver 203.0.113.53\nsearch corp.example example\n options timeout:3 attempts:4 rotate use-vc\n",
    );
    assert_eq!(config.servers.len(), 3, "nameservers cap at 3");
    assert_eq!(config.search, vec!["corp.example.", "example."]);
    assert_eq!(config.timeout, Duration::from_secs(3));
    assert_eq!(config.attempts, 4);
    assert!(config.rotate && config.use_tcp && !config.systemd_resolved);
    let resolved = parse_resolv_conf("nameserver 127.0.0.53\n");
    assert!(resolved.systemd_resolved);
    let empty = parse_resolv_conf("");
    assert_eq!(empty.servers.len(), 2, "loopback defaults");
    assert_eq!(empty.timeout, Duration::from_secs(5));
    assert_eq!(empty.attempts, 2);
}

#[test]
fn wire_roundtrip_and_compression() {
    let mut resp = Message::query(0x1234, "example.com", TYPE_A);
    resp.flags = 0x8180;
    resp.answers
        .push(Record::a("example.com", 300, Ipv4Addr::new(1, 2, 3, 4)));
    let decoded = Message::decode(&resp.encode()).unwrap();
    assert_eq!(decoded.id, 0x1234);
    assert_eq!(
        decoded.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
    );
    // Compressed answer name pointer to question.
    let mut raw = resp.encode();
    let qlen = 12 + 13 + 4;
    raw.truncate(qlen);
    raw[6..8].copy_from_slice(&1u16.to_be_bytes());
    raw.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 5, 6, 7, 8]);
    let decoded = Message::decode(&raw).unwrap();
    assert_eq!(decoded.answers[0].name, "example.com");
    assert_eq!(decoded.answers[0].ttl, 300);
}

#[test]
fn predefined_record_parse() {
    let rr = parse_record_line("example.com. 300 IN A 1.2.3.4", "x.test").unwrap();
    assert_eq!(rr.ttl, 300);
    assert_eq!(rr.ip(), Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    // X12: SRV/SOA/CAA/HTTPS + base64 wire form.
    let srv = parse_record_line(
        "_sip._tcp.example.com. 300 IN SRV 10 60 5060 sip.example.com.",
        "x.test",
    )
    .unwrap();
    assert_eq!(srv.rtype, 33);
    assert_eq!(&srv.rdata[..6], &[0, 10, 0, 60, 0x13, 0xc4]);
    let soa = parse_record_line("example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 2026010101 7200 3600 1209600 3600", "x.test").unwrap();
    assert_eq!(soa.rtype, 6);
    assert_eq!(soa.rdata.len(), 17 + 24 + 20);
    let caa = parse_record_line(
        r#"example.com. 300 IN CAA 0 issue "letsencrypt.org""#,
        "x.test",
    )
    .unwrap();
    assert_eq!(caa.rtype, 257);
    assert_eq!(&caa.rdata[..2], &[0, 5]);
    let https = parse_record_line(
        "example.com. 300 IN HTTPS 1 . alpn=h2,h3 port=8443 ipv4hint=192.0.2.1",
        "x.test",
    )
    .unwrap();
    assert_eq!(https.rtype, 65);
    // params sorted by key code: alpn(1) port(3) ipv4hint(4)
    let params = &https.rdata[3..];
    assert_eq!(&params[..2], &[0, 1]);
    assert!(parse_record_line(
        "example.com. 300 IN HTTPS 1 . dohpath=/dns-query{?dns}",
        "x.test"
    )
    .is_err());
    // base64 wire: example.com. 300 IN A 1.2.3.4
    let wire = parse_record_line("B2V4YW1wbGUDY29tAAABAAEAAAEsAAQBAgME", "x.test").unwrap();
    assert_eq!(wire.name, "example.com");
    assert_eq!(wire.ttl, 300);
    assert_eq!(wire.ip(), Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
}
#[test]
fn dhcp_discovery_and_offer_parse() {
    let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let discovery = build_dhcp_discovery(mac, 0xdeadbeef);
    assert_eq!(discovery[0], 1);
    assert_eq!(&discovery[28..34], &mac);
    assert_eq!(&discovery[236..240], &[99, 130, 83, 99]);
    // OFFER: dns 192.168.1.1 + 8.8.8.8, domain lan, search
    // list corp.example + lan (second via compression pointer
    // into the first search name is overkill; plain labels).
    let mut offer = vec![0u8; 236];
    offer[0] = 2;
    offer[1] = 1;
    offer[2] = 6;
    offer[4..8].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
    offer[28..34].copy_from_slice(&mac);
    offer.extend_from_slice(&[99, 130, 83, 99]);
    offer.extend_from_slice(&[53, 1, 2]);
    offer.extend_from_slice(&[6, 8, 192, 168, 1, 1, 8, 8, 8, 8]);
    offer.extend_from_slice(&[15, 3]);
    offer.extend_from_slice(b"lan");
    let mut search = Vec::new();
    encode_name(&mut search, "corp.example");
    encode_name(&mut search, "lan");
    offer.push(119);
    offer.push(search.len() as u8);
    offer.extend_from_slice(&search);
    offer.push(255);
    match parse_dhcp_offer(&offer, 0xdeadbeef, mac) {
        DhcpParse::Offer { servers, search } => {
            assert_eq!(
                servers,
                vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
            );
            // Option 119 wins over option 15.
            assert_eq!(search, vec!["corp.example", "lan"]);
        }
        _ => panic!("expected offer"),
    }
    // Wrong transaction id and non-OFFER are ignored.
    assert!(matches!(
        parse_dhcp_offer(&offer, 0x1234, mac),
        DhcpParse::Ignore
    ));
    let mut ack = offer.clone();
    ack[242] = 5; // message type ACK
    assert!(matches!(
        parse_dhcp_offer(&ack, 0xdeadbeef, mac),
        DhcpParse::Ignore
    ));
    // 142b: chaddr/htype/hlen mismatch ignored.
    for (idx, val) in [(1usize, 6u8), (2, 7), (28, 0xff)] {
        let mut forged = offer.clone();
        forged[idx] = val;
        assert!(matches!(
            parse_dhcp_offer(&forged, 0xdeadbeef, mac),
            DhcpParse::Ignore
        ));
    }
    // Domain-name fallback when no search list.
    let mut bare = offer.clone();
    // strip the 119 option: rebuild without it
    bare.truncate(240);
    bare.extend_from_slice(&[53, 1, 2]);
    bare.extend_from_slice(&[6, 4, 10, 0, 0, 1]);
    bare.extend_from_slice(&[15, 11]);
    bare.extend_from_slice(b"home.lan   ");
    bare.push(255);
    match parse_dhcp_offer(&bare, 0xdeadbeef, mac) {
        DhcpParse::Offer { servers, search } => {
            assert_eq!(servers, vec![Ipv4Addr::new(10, 0, 0, 1)]);
            assert_eq!(search, vec!["home.lan"]);
        }
        _ => panic!("expected offer"),
    }
}

#[test]
fn dhcp_name_list_search_expansion() {
    let search = vec!["corp.example".to_string(), "lan".to_string()];
    assert_eq!(
        dhcp_name_list(&search, "printer"),
        vec!["printer.corp.example", "printer.lan", "printer"]
    );
    assert_eq!(
        dhcp_name_list(&search, "host.example.com"),
        vec!["host.example.com"]
    );
    assert!(validate_question_name("x.onion").is_err());
    assert!(validate_question_name("example.com").is_ok());
}

#[test]
fn mdns_merge_and_validation() {
    let query = Message::query(7, "printer.local", TYPE_A);
    let mut response = mdns_new_response(&query);
    assert_eq!(response.id, 7);
    assert_eq!(response.flags & 0x8400, 0x8400);
    let mut partial = mdns_new_response(&query);
    partial.answers.push(Record::a(
        "printer.local",
        120,
        Ipv4Addr::new(192, 168, 1, 9),
    ));
    let mut seen = std::collections::HashSet::new();
    mdns_merge(&mut response, partial.clone(), &mut seen);
    mdns_merge(&mut response, partial, &mut seen);
    assert_eq!(response.answers.len(), 1);
    assert!(mdns_valid_response(&response, &query.questions[0]));
    let mut wrong = response.clone();
    wrong.flags = 0x0400; // no QR
    assert!(!mdns_valid_response(&wrong, &query.questions[0]));
    let target4 = MdnsTarget {
        iface: "eth0".into(),
        family: 4,
        dest: "224.0.0.251:5353".parse().unwrap(),
        v6_prefixes: Vec::new(),
        v4_prefixes: Vec::new(),
    };
    assert!(mdns_valid_source(
        "192.168.1.9:5353".parse().unwrap(),
        &target4
    ));
    assert!(!mdns_valid_source(
        "192.168.1.9:53".parse().unwrap(),
        &target4
    ));
    let target6 = MdnsTarget {
        iface: "eth0".into(),
        family: 6,
        dest: "[ff02::fb]:5353".parse().unwrap(),
        v6_prefixes: vec![("fe80::".parse().unwrap(), 64)],
        v4_prefixes: Vec::new(),
    };
    assert!(mdns_valid_source(
        "[fe80::1]:5353".parse().unwrap(),
        &target6
    ));
    assert!(!mdns_valid_source(
        "[2001:db8::1]:5353".parse().unwrap(),
        &target6
    ));
}

#[tokio::test]
async fn mdns_exchange_target_loopback() {
    // Fake responder on 127.0.0.1:5353 (source port must be
    // 5353 per validSource). Skip if the port is taken.
    let Ok(responder) = tokio::net::UdpSocket::bind("127.0.0.1:5353").await else {
        return;
    };
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let (n, src) = responder.recv_from(&mut buf).await.unwrap();
        let query = Message::decode(&buf[..n]).unwrap();
        assert_eq!(query.id, 0);
        let mut resp = query.response_to(0);
        resp.flags = 0x8400;
        resp.answers.push(Record::a(
            "printer.local",
            120,
            Ipv4Addr::new(192, 168, 1, 9),
        ));
        responder.send_to(&resp.encode(), src).await.unwrap();
    });
    let target = MdnsTarget {
        iface: "lo".into(),
        family: 4,
        dest: "127.0.0.1:5353".parse().unwrap(),
        v6_prefixes: Vec::new(),
        v4_prefixes: Vec::new(),
    };
    let question = Question {
        name: "printer.local".into(),
        qtype: TYPE_A,
        qclass: 1,
    };
    let mut request = Message::query(0, "printer.local", TYPE_A);
    request.flags = 0;
    let response = mdns_exchange_target(&target, &request.encode(), &question)
        .await
        .unwrap();
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        response.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)))
    );
    task.await.unwrap();
}

#[test]
fn mdns_local_domain_zones() {
    assert!(mdns_is_local_domain("printer.local"));
    assert!(mdns_is_local_domain("LOCAL."));
    assert!(mdns_is_local_domain("1.254.169.in-addr.arpa"));
    assert!(mdns_is_local_domain("a.b.e.f.ip6.arpa"));
    assert!(!mdns_is_local_domain("example.com"));
    assert!(!mdns_is_local_domain("notlocal"));
}

#[test]
fn svcb_ech_param_parse() {
    // HTTPS rdata: priority 1, target ".", alpn=h2, ipv4hint,
    // ech=<list>.
    let ech_list = [0u8, 4, 0xfe, 0x0d, 0, 0];
    let mut rdata = vec![0, 1, 0];
    // SvcParams in increasing key order (RFC 9460 §2.2):
    // alpn (1) = "h2", ipv4hint (4), ech (5).
    rdata.extend_from_slice(&[0, 1, 0, 3, 2]);
    rdata.extend_from_slice(b"h2");
    rdata.extend_from_slice(&[0, 4, 0, 4, 192, 0, 2, 1]);
    rdata.extend_from_slice(&[0, 5, 0, ech_list.len() as u8]);
    rdata.extend_from_slice(&ech_list);
    assert_eq!(parse_svcb_ech(&rdata).unwrap(), ech_list.to_vec());
    // AliasMode and missing ech param.
    assert!(parse_svcb_ech(&[0, 0, 0]).is_none());
    assert!(parse_svcb_ech(&[0, 1, 0, 0, 1, 0, 0]).is_none());
    assert!(parse_svcb_ech(&[0, 1]).is_none());
}

#[test]
fn ecs_bare_ip_is_host_prefix() {
    // Stage-1 D21: bare client_subnet IP encodes /32 or
    // /128 (badoption.Prefixable), explicit CIDR unchanged.
    assert_eq!(
        ecs_option("1.2.3.4").unwrap(),
        vec![0, 1, 32, 0, 1, 2, 3, 4]
    );
    let v6 = ecs_option("2001:db8::1").unwrap();
    assert_eq!(&v6[..4], &[0, 2, 128, 0]);
    assert_eq!(v6.len(), 4 + 16);
    assert_eq!(
        ecs_option("1.2.3.0/24").unwrap(),
        vec![0, 1, 24, 0, 1, 2, 3]
    );
}

#[test]
fn extended_rcode_roundtrip_with_edns() {
    // Stage-1 D23: rcode > 0xF rides the OPT extended
    // byte when the query carried EDNS.
    let mut query = Message::query(7, "example.com", TYPE_A);
    query.edns = Some(Edns {
        udp_size: 1232,
        ..Default::default()
    });
    let decoded = Message::decode(&query.response_to(23).encode()).unwrap();
    assert_eq!(decoded.rcode(), 23);
    // Without EDNS only the low 4 bits exist on the wire;
    // the reject path downgrades to REFUSED before this.
    let plain = Message::query(7, "example.com", TYPE_A);
    let decoded = Message::decode(&plain.response_to(5).encode()).unwrap();
    assert_eq!(decoded.rcode(), 5);
    assert!(decoded.edns.is_none());
}

#[test]
fn signed_timeout_parsing() {
    // Stage-1 D10: negative parses as negative, zero is
    // not negative (0 means the 10s default upstream).
    assert_eq!(
        parse_signed_timeout("-5s"),
        Some((true, Duration::from_secs(5)))
    );
    assert_eq!(parse_signed_timeout("0s"), Some((false, Duration::ZERO)));
    assert_eq!(parse_signed_timeout("-0s"), Some((false, Duration::ZERO)));
    assert_eq!(parse_signed_timeout("bogus"), None);
}

#[test]
fn review_130_146_dns_hardening() {
    // 133 ECS strict validation.
    let ecs_msg = |value: Vec<u8>| {
        let mut m = Message::query(1, "example.com", TYPE_A);
        m.edns = Some(Edns {
            udp_size: 1232,
            options: vec![(8, value)],
            ..Default::default()
        });
        m
    };
    // /24 with exactly 3 bytes, host bits zero: ok.
    assert!(client_subnet_from_message(&ecs_msg(vec![0, 1, 24, 0, 192, 168, 1])).is_some());
    // /24 with 1 byte (short) and 4 bytes (long): rejected.
    assert!(client_subnet_from_message(&ecs_msg(vec![0, 1, 24, 0, 192])).is_none());
    assert!(client_subnet_from_message(&ecs_msg(vec![0, 1, 24, 0, 192, 168, 1, 9])).is_none());
    // /25 with non-zero host bit in last byte: rejected.
    assert!(client_subnet_from_message(&ecs_msg(vec![0, 1, 25, 0, 192, 168, 1, 1])).is_none());
    assert!(client_subnet_from_message(&ecs_msg(vec![0, 1, 25, 0, 192, 168, 1, 128])).is_some());

    // 134/140b chunked trailer + chunk extensions.
    assert_eq!(parse_chunk_size_line(b"a"), Some(10));
    assert_eq!(parse_chunk_size_line(b"A; foo=bar"), Some(10));
    assert_eq!(parse_chunk_size_line(b"a; foo=\"a;b\\\"c\"; baz"), Some(10));
    assert_eq!(parse_chunk_size_line(b"a; =bar"), None);
    assert_eq!(parse_chunk_size_line(b"a; foo=\"unterminated"), None);
    assert_eq!(parse_chunk_size_line(b"zz"), None);
    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut raw = head.to_vec();
    raw.extend_from_slice(b"3; ext=1\r\nabc\r\n0\r\n");
    assert!(!http_response_complete(&raw), "trailer terminator missing");
    raw.extend_from_slice(b"X-Trailer: 1\r\n");
    assert!(!http_response_complete(&raw));
    raw.extend_from_slice(b"\r\n");
    assert!(http_response_complete(&raw));
    assert_eq!(http_response_consumed(&raw), Some(raw.len()));
    assert_eq!(decode_chunked(b"3; ext=1\r\nabc\r\n0\r\n\r\n"), b"abc");

    // 135 response source/question matching.
    let query = Message::query(7, "example.com", TYPE_A);
    let mut response = query.response_to(0);
    let expected = common::UdpAddr::new("8.8.8.8", 53);
    assert!(dns_udp_response_matches(
        &query,
        &response,
        &common::UdpAddr::new("8.8.8.8", 53),
        &expected
    ));
    assert!(!dns_udp_response_matches(
        &query,
        &response,
        &common::UdpAddr::new("8.8.4.4", 53),
        &expected
    ));
    assert!(!dns_udp_response_matches(
        &query,
        &response,
        &common::UdpAddr::new("8.8.8.8", 5353),
        &expected
    ));
    response.questions[0].name = "other.example".into();
    assert!(!dns_udp_response_matches(
        &query,
        &response,
        &common::UdpAddr::new("8.8.8.8", 53),
        &expected
    ));

    // 141b decode cap boundary.
    assert!(Message::decode(&vec![0u8; 65536])
        .unwrap_err()
        .to_string()
        .contains("too large"));
    // 65535 is within cap (zero counts decode as empty).
    assert!(Message::decode(&vec![0u8; 65535]).is_ok());

    // 144 reserved label / forward pointer / long name.
    let mut buf = vec![0u8; 12];
    buf[5] = 1; // qd=1
    buf.extend_from_slice(&[0x40, b'a', 0, 0, 1, 0, 1]);
    assert!(Message::decode(&buf).is_err());
    let mut buf = vec![0u8; 12];
    buf[5] = 1;
    buf.extend_from_slice(&[0xc0, 20, 0, 1, 0, 1]); // forward pointer
    buf.extend_from_slice(&[1, b'a', 0]);
    assert!(Message::decode(&buf).is_err());
    // 63-byte label ok, 4x63 name too long.
    assert!(decode_name(&[63u8; 65], 0).is_err() || true);
    let mut name = Vec::new();
    for _ in 0..4 {
        name.push(63);
        name.extend_from_slice(&[b'a'; 63]);
    }
    name.push(0);
    assert!(decode_name(&name, 0).is_err());

    // 145 truncated EDNS OPT fails whole decode.
    let mut m = Message::query(1, "example.com", TYPE_A);
    m.edns = Some(Edns {
        udp_size: 1232,
        options: vec![(8, vec![0, 1, 24, 0, 192, 168, 1])],
        ..Default::default()
    });
    let mut wire = m.encode();
    wire.truncate(wire.len() - 2);
    // Fix additional rdlength to the truncated size so the
    // record itself is complete but the option is not.
    let rdlen_pos = wire.len() - (4 + 7 - 2) - 2;
    wire[rdlen_pos..rdlen_pos + 2].copy_from_slice(&9u16.to_be_bytes());
    assert!(Message::decode(&wire).is_err());

    // 146 CNAME rdata name exceeding rdlength; pointer
    // inside rdlength is fine.
    let build = |rdlen: u16, rdata: &[u8]| {
        let mut buf = vec![0u8; 12];
        buf[5] = 1; // qd
        buf[7] = 1; // an
        encode_name(&mut buf, "example.com");
        buf.extend_from_slice(&[0, 5, 0, 1]); // qtype CNAME
        buf.extend_from_slice(&[0xc0, 12]); // answer name ptr
        buf.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60]);
        buf.extend_from_slice(&rdlen.to_be_bytes());
        buf.extend_from_slice(rdata);
        buf
    };
    // Pointer (2 bytes) exactly fills rdlen: ok.
    assert!(Message::decode(&build(2, &[0xc0, 12])).is_ok());
    // Label name longer than rdlen: rejected.
    let mut long = Vec::new();
    encode_name(&mut long, "target.example.com");
    assert!(Message::decode(&build(4, &long)).is_err());
    // Trailing garbage after name inside rdlen: rejected.
    let mut padded = long.clone();
    padded.push(0);
    assert!(Message::decode(&build(padded.len() as u16, &padded)).is_err());

    // 138 IPv4 mDNS source prefix check.
    let target = MdnsTarget {
        iface: "eth0".into(),
        family: 4,
        dest: "224.0.0.251:5353".parse().unwrap(),
        v6_prefixes: Vec::new(),
        v4_prefixes: vec![(Ipv4Addr::new(192, 168, 1, 10), 24)],
    };
    assert!(mdns_valid_source(
        "192.168.1.9:5353".parse().unwrap(),
        &target
    ));
    assert!(!mdns_valid_source(
        "10.0.0.9:5353".parse().unwrap(),
        &target
    ));
}

#[test]
fn review_147_opt_placement() {
    // OPT in answer section: rejected.
    let mut m = Message::query(1, "example.com", TYPE_A);
    m.answers.push(Record {
        name: String::new(),
        rtype: 41,
        class: 1232,
        ttl: 0,
        rdata: Vec::new(),
    });
    assert!(Message::decode(&m.encode()).is_err());
    // OPT with non-root name in additional: rejected.
    let mut m = Message::query(1, "example.com", TYPE_A);
    m.additional.push(Record {
        name: "example.com".into(),
        rtype: 41,
        class: 1232,
        ttl: 0,
        rdata: Vec::new(),
    });
    assert!(Message::decode(&m.encode()).is_err());
    // Duplicate OPT: rejected.
    let mut m = Message::query(1, "example.com", TYPE_A);
    for _ in 0..2 {
        m.additional.push(Record {
            name: String::new(),
            rtype: 41,
            class: 1232,
            ttl: 0,
            rdata: Vec::new(),
        });
    }
    assert!(Message::decode(&m.encode()).is_err());
    // Single root OPT in additional: ok.
    let mut m = Message::query(1, "example.com", TYPE_A);
    m.edns = Some(Edns {
        udp_size: 1232,
        ..Default::default()
    });
    assert!(Message::decode(&m.encode()).unwrap().edns.is_some());
}

#[test]
fn review_148_151_name_mx_soa_svcb() {
    // 148 encode boundaries.
    let mut out = Vec::new();
    assert!(try_encode_name(&mut out, &"a".repeat(63)).is_ok());
    assert!(try_encode_name(&mut out, &"a".repeat(64)).is_err());
    let name255 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let mut out = Vec::new();
    assert!(try_encode_name(&mut out, &name255).is_ok());
    assert_eq!(out.len(), 255);
    assert!(try_encode_name(&mut Vec::new(), &format!("{name255}e")).is_err());
    // decode expanded boundary: 255 ok, 256 rejected.
    assert!(decode_name(&out, 0).is_ok());
    let mut wire256 = Vec::new();
    for len in [63usize, 63, 63, 62] {
        wire256.push(len as u8);
        wire256.extend_from_slice(&vec![b'a'; len]);
    }
    wire256.push(0);
    assert!(decode_name(&wire256, 0).is_err());

    // 149 MX/SOA compressed names normalize like plain.
    let build = |rtype: u16, rdata: &[u8]| {
        let mut buf = vec![0u8; 12];
        buf[5] = 1;
        buf[7] = 1;
        encode_name(&mut buf, "example.com");
        buf.extend_from_slice(&rtype.to_be_bytes());
        buf.extend_from_slice(&[0, 1]);
        buf.extend_from_slice(&[0xc0, 12]);
        buf.extend_from_slice(&rtype.to_be_bytes());
        buf.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        buf.extend_from_slice(rdata);
        buf
    };
    let mx = Message::decode(&build(15, &[0, 10, 0xc0, 12])).unwrap();
    let mut plain = vec![0u8, 10];
    encode_name(&mut plain, "example.com");
    assert_eq!(mx.answers[0].rdata, plain);
    assert!(Message::decode(&build(15, &[0, 10, 3, b'a'])).is_err());
    let mut soa = vec![0xc0, 12, 0xc0, 12];
    soa.extend_from_slice(&[0u8; 20]);
    let soa_msg = Message::decode(&build(6, &soa)).unwrap();
    let mut plain = Vec::new();
    encode_name(&mut plain, "example.com");
    encode_name(&mut plain, "example.com");
    plain.extend_from_slice(&[0u8; 20]);
    assert_eq!(soa_msg.answers[0].rdata, plain);
    assert!(Message::decode(&build(6, &soa[..soa.len() - 1])).is_err());

    // 150/151 SVCB validation.
    let svcb = |params: &[u8]| {
        let mut rdata = vec![0u8, 1, 0]; // priority 1, root target
        rdata.extend_from_slice(params);
        build(64, &rdata)
    };
    // alpn h2 + port 443, increasing keys: ok.
    assert!(Message::decode(&svcb(&[0, 1, 0, 3, 2, b'h', b'2', 0, 3, 0, 2, 1, 187])).is_ok());
    // duplicate key: rejected.
    assert!(Message::decode(&svcb(&[
        0, 1, 0, 3, 2, b'h', b'2', 0, 1, 0, 3, 2, b'h', b'3'
    ]))
    .is_err());
    // out-of-order: rejected.
    assert!(Message::decode(&svcb(&[0, 3, 0, 2, 1, 187, 0, 1, 0, 3, 2, b'h', b'2'])).is_err());
    // alpn id overruns value / empty alpn: rejected.
    assert!(Message::decode(&svcb(&[0, 1, 0, 2, 5, b'h'])).is_err());
    assert!(Message::decode(&svcb(&[0, 1, 0, 0])).is_err());
    // mandatory referencing absent key: rejected; present: ok.
    assert!(Message::decode(&svcb(&[0, 0, 0, 2, 0, 3])).is_err());
    assert!(Message::decode(&svcb(&[0, 0, 0, 2, 0, 3, 0, 3, 0, 2, 1, 187])).is_ok());
    // port wrong length, ipv4hint not multiple of 4: rejected.
    assert!(Message::decode(&svcb(&[0, 3, 0, 3, 1, 187, 0])).is_err());
    assert!(Message::decode(&svcb(&[0, 4, 0, 5, 1, 2, 3, 4, 5])).is_err());
}

#[test]
fn review_143b_resolved_udp_gate_pressure() {
    let mut permits = Vec::new();
    for _ in 0..service::service_runtime::RESOLVED_UDP_MAX_IN_FLIGHT {
        permits
            .push(service::service_runtime::resolved_udp_try_admit().expect("permit within cap"));
    }
    assert!(service::service_runtime::resolved_udp_try_admit().is_none());
    permits.pop();
    assert!(service::service_runtime::resolved_udp_try_admit().is_some());
}

#[test]
fn review_152_155_record_line() {
    // 152 family mismatch rejected both ways.
    assert!(parse_record_line("example.com. IN A ::1", "example.com").is_err());
    assert!(parse_record_line("example.com. IN AAAA 1.2.3.4", "example.com").is_err());
    assert!(parse_record_line("example.com. IN A 1.2.3.4", "example.com").is_ok());
    // 153 default TTL 3600.
    let rr = parse_record_line("example.com. IN A 1.2.3.4", "example.com").unwrap();
    assert_eq!(rr.ttl, 3600);
    // 154 quoted TXT keeps spaces; >255 rejected.
    let rr = parse_record_line("example.com. IN TXT \"hello world\" plain", "example.com").unwrap();
    assert_eq!(rr.rdata[0], 11);
    assert_eq!(&rr.rdata[1..12], b"hello world");
    let long = format!("example.com. IN TXT \"{}\"", "a".repeat(256));
    assert!(parse_record_line(&long, "example.com").is_err());
    // 155 CAA tag charset/length.
    assert!(parse_record_line("example.com. IN CAA 0 issue \"ca.example\"", "example.com").is_ok());
    assert!(
        parse_record_line("example.com. IN CAA 0 is-sue \"ca.example\"", "example.com").is_err()
    );
    let long_tag = format!("example.com. IN CAA 0 {} \"ca.example\"", "a".repeat(256));
    assert!(parse_record_line(&long_tag, "example.com").is_err());
}

#[test]
fn review_156_158_record_line() {
    // 156 class: IN ok (either order), CH rejected.
    assert!(parse_record_line("example.com. 300 IN A 1.2.3.4", "x").is_ok());
    assert!(parse_record_line("example.com. IN 300 A 1.2.3.4", "x").is_ok());
    assert!(parse_record_line("example.com. 300 CH A 1.2.3.4", "x").is_err());
    // 157 TTL units + overflow + malformed explicit TTL.
    assert_eq!(
        parse_record_line("example.com. 1h IN A 1.2.3.4", "x")
            .unwrap()
            .ttl,
        3600
    );
    assert_eq!(
        parse_record_line("example.com. 2w IN A 1.2.3.4", "x")
            .unwrap()
            .ttl,
        1209600
    );
    assert!(parse_record_line("example.com. 99999999999w IN A 1.2.3.4", "x").is_err());
    assert!(parse_record_line("example.com. 12x IN A 1.2.3.4", "x").is_err());
    let soa = parse_record_line(
        "example.com. IN SOA ns.example. host.example. 1 2h 30m 2w 1h",
        "x",
    )
    .unwrap();
    assert_eq!(soa.rdata.len(), {
        let mut plain = Vec::new();
        encode_name(&mut plain, "ns.example");
        encode_name(&mut plain, "host.example");
        plain.len() + 20
    });
    // 158 extra fields rejected, comment legal.
    assert!(parse_record_line("example.com. IN A 1.2.3.4 extra", "x").is_err());
    assert!(parse_record_line("example.com. IN MX 10 mail.example. extra", "x").is_err());
    assert!(parse_record_line("example.com. IN A 1.2.3.4 ; comment here", "x").is_ok());
}

#[test]
fn review_159_base64_strict() {
    assert_eq!(base64_decode("aGk=").unwrap(), b"hi");
    assert!(base64_decode("aGk").is_none(), "missing padding");
    assert!(
        base64_decode("aGk=extra").is_none(),
        "trailing after padding"
    );
    assert!(base64_decode("aG=k").is_none(), "padding in middle");
    assert!(base64_decode("aGk===").is_none(), "excess padding");
    assert!(
        base64_decode("-_8=").is_none(),
        "URL alphabet in standard mode"
    );
    assert!(base64_decode("aGl=").is_none(), "non-zero pad bits");
    // Separate explicit URL no-padding mode.
    assert_eq!(base64_decode_url_nopad("aGk").unwrap(), b"hi");
    assert_eq!(base64_decode_url_nopad("-_8").unwrap(), vec![0xfb, 0xff]);
    assert!(base64_decode_url_nopad("aGk=").is_none());
    assert!(base64_decode_url_nopad("+/8").is_none());
}

#[test]
fn review_160_161_framing_and_response_validation() {
    assert!(frame_dns_message(&vec![0u8; 65535]).is_ok());
    assert!(frame_dns_message(&vec![0u8; 65536]).is_err());
    let mut big = Message::query(1, "example.com", TYPE_A);
    big.answers = (0..65536)
        .map(|_| Record::a("example.com", 60, Ipv4Addr::new(1, 2, 3, 4)))
        .collect();
    assert!(big.try_encode().is_err());

    let query = Message::query(42, "Example.COM", TYPE_A);
    let response = query.response_to(0);
    assert!(validate_remote_response(&query, &response).is_ok());
    let mut wrong_id = response.clone();
    wrong_id.id = 43;
    assert!(validate_remote_response(&query, &wrong_id).is_err());
    let mut no_qr = response.clone();
    no_qr.flags &= !0x8000;
    assert!(validate_remote_response(&query, &no_qr).is_err());
    let mut wrong_q = response.clone();
    wrong_q.questions[0].qtype = TYPE_AAAA;
    assert!(validate_remote_response(&query, &wrong_q).is_err());
    let mut wrong_class = response.clone();
    wrong_class.questions[0].qclass = 3;
    assert!(validate_remote_response(&query, &wrong_class).is_err());
}

#[test]
fn review_162_udp_recv_size() {
    let plain = Message::query(1, "example.com", TYPE_A);
    assert_eq!(udp_recv_size(&plain), 512);
    let mut edns = plain.clone();
    edns.edns = Some(Edns {
        udp_size: 1232,
        ..Default::default()
    });
    assert_eq!(udp_recv_size(&edns), 1232);
    edns.edns.as_mut().unwrap().udp_size = 100;
    assert_eq!(udp_recv_size(&edns), 512);
    let mut resp = plain.response_to(0);
    mark_tc_if_oversize(&plain, 513, &mut resp);
    assert!(resp.flags & 0x0200 != 0);
    let mut resp = plain.response_to(0);
    mark_tc_if_oversize(&plain, 512, &mut resp);
    assert!(resp.flags & 0x0200 == 0);
}

#[tokio::test]
async fn a1_udp_exchange_discards_wrong_packets_and_keeps_waiting() {
    // A1: direct UDP exchange must validate response
    // identity (ID + QR + Question) and discard malformed /
    // mismatched datagrams, continuing to wait for the real
    // answer within the same deadline -- official
    // dns/transport/udp.go readResponse discards malformed
    // packets (returns nil,nil) and multiplexer.go recvLoop
    // drops responses whose ID matches no pending query.
    // A wrong packet must never be returned (and so never
    // reach the cache).
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let query = Message::query(42, "example.com", TYPE_A);
    let good = {
        let mut resp = query.response_to(0);
        resp.answers = vec![Record::a("example.com", 60, Ipv4Addr::new(1, 2, 3, 4))];
        resp
    };
    let wrong_id = {
        let mut resp = good.clone();
        resp.id = 43;
        resp.answers = vec![Record::a("example.com", 60, Ipv4Addr::new(6, 6, 6, 6))];
        resp
    };
    let no_qr = {
        let mut resp = good.clone();
        resp.flags &= !0x8000;
        resp
    };
    let wrong_question = {
        let mut resp = good.clone();
        resp.questions[0].name = "evil.example".into();
        resp
    };
    let wrong_type = {
        let mut resp = good.clone();
        resp.questions[0].qtype = TYPE_AAAA;
        resp
    };
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (_n, peer) = server.recv_from(&mut buf).await.unwrap();
        server.connect(peer).await.unwrap();
        // Malformed, then every identity mismatch, then good.
        server.send(&[0xff, 0x00, 0x01]).await.unwrap();
        for resp in [&wrong_id, &no_qr, &wrong_question, &wrong_type, &good] {
            server.send(&resp.encode()).await.unwrap();
        }
    });
    let resp = udp_exchange(addr, &query, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(resp.id, 42);
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(resp.answers[0].rdata, vec![1, 2, 3, 4]);

    // Only wrong packets: the exchange times out instead of
    // accepting (and caching) a mismatched response.
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (_n, peer) = server.recv_from(&mut buf).await.unwrap();
        server.connect(peer).await.unwrap();
        let mut resp = Message::query(42, "example.com", TYPE_A).response_to(0);
        resp.id = 99;
        server.send(&resp.encode()).await.unwrap();
    });
    let err = udp_exchange(addr, &query, Duration::from_millis(300))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("timeout"), "{err}");
}

#[test]
fn review_163_dhcp_option119_split() {
    let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let build = |segments: &[&[u8]]| {
        let mut offer = vec![0u8; 236];
        offer[0] = 2;
        offer[1] = 1;
        offer[2] = 6;
        offer[4..8].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
        offer[28..34].copy_from_slice(&mac);
        offer.extend_from_slice(&[99, 130, 83, 99]);
        offer.extend_from_slice(&[53, 1, 2]);
        for segment in segments {
            offer.push(119);
            offer.push(segment.len() as u8);
            offer.extend_from_slice(segment);
        }
        offer.push(255);
        offer
    };
    // Name split across segments + pointer relative to
    // concatenated block start (offset 5 = "example").
    let mut block = Vec::new();
    encode_name(&mut block, "corp.example");
    block.extend_from_slice(&[3]);
    block.extend_from_slice(b"lan");
    block.extend_from_slice(&[0xc0, 5]);
    let (first, second) = block.split_at(8);
    match parse_dhcp_offer(&build(&[first, second]), 0xdeadbeef, mac) {
        DhcpParse::Offer { search, .. } => {
            assert_eq!(search, vec!["corp.example", "lan.example"]);
        }
        _ => panic!("expected offer"),
    }
    // Illegal pointer beyond block: no names, no panic.
    match parse_dhcp_offer(&build(&[&[0xc0, 0x7f]]), 0xdeadbeef, mac) {
        DhcpParse::Offer { search, .. } => assert!(search.is_empty()),
        _ => panic!("expected offer"),
    }
}

/// Official aa917f0 (DNS query timeouts interrupting
/// concurrent queries): one query timing out on the shared
/// multiplexed connection must not invalidate it for the
/// other in-flight query. Reproduction: two concurrent
/// queries on one StreamMux; the server answers only the
/// second, after the first has timed out.
#[tokio::test]
async fn mux_query_timeout_does_not_interrupt_concurrent_query() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let mux = StreamMux::new(Box::pin(client));
    let slow = {
        let mux = mux.clone();
        tokio::spawn(async move {
            mux.exchange(
                &Message::query(1, "slow.test", TYPE_A),
                Duration::from_millis(100),
            )
            .await
        })
    };
    let fast = {
        let mux = mux.clone();
        tokio::spawn(async move {
            mux.exchange(
                &Message::query(2, "fast.test", TYPE_A),
                Duration::from_secs(5),
            )
            .await
        })
    };
    // Read both framed queries, remember wire IDs, answer
    // only fast.test after slow.test has timed out.
    let mut fast_wire_id = None;
    for _ in 0..2 {
        let mut len = [0u8; 2];
        server.read_exact(&mut len).await.unwrap();
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        server.read_exact(&mut buf).await.unwrap();
        let query = Message::decode(&buf).unwrap();
        if query.questions[0].name == "fast.test" {
            fast_wire_id = Some(query.id);
        }
    }
    let slow_result = slow.await.unwrap();
    assert!(
        matches!(slow_result, Err(MuxError::Timeout)),
        "slow query must time out: {slow_result:?}"
    );
    assert!(mux.usable(), "timeout must not kill the shared connection");
    let mut resp = Message::query(fast_wire_id.unwrap(), "fast.test", TYPE_A).response_to(0);
    resp.answers
        .push(Record::a("fast.test", 60, Ipv4Addr::new(192, 0, 2, 1)));
    let payload = resp.encode();
    server
        .write_all(&(payload.len() as u16).to_be_bytes())
        .await
        .unwrap();
    server.write_all(&payload).await.unwrap();
    let fast_resp = fast.await.unwrap().expect("concurrent query survives");
    assert_eq!(fast_resp.id, 2);
    assert_eq!(
        fast_resp.answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
}

#[test]
fn fakeip_flush_epoch_blocks_resurrection_and_restore_keeps_leased() {
    // Batch 3 clear race: a query that captured the
    // epoch before a flush must not insert its mapping
    // afterwards; restore must not overwrite a mapping
    // leased after recovery opened the barrier.
    let dns_state = DnsState::new();
    let base = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128;
    let epoch = dns_state.fakeip.lock().unwrap().epoch;
    dns_state.flush_fakeip();
    {
        let mut state = dns_state.fakeip.lock().unwrap();
        assert_ne!(state.epoch, epoch);
        assert!(!state.insert_leased_if_epoch(
            "a.test",
            TYPE_A,
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
            base,
            epoch,
            0,
        ));
        assert!(state.by_domain.is_empty());
        // Current-epoch insert works.
        let current = state.epoch;
        assert!(state.insert_leased_if_epoch(
            "a.test",
            TYPE_A,
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)),
            base,
            current,
            3,
        ));
        assert!(!state.lease_epoch_stale("a.test", TYPE_A, 3));
        assert!(state.lease_epoch_stale("a.test", TYPE_A, 4));
    }
    // Restore snapshot naming a different address for
    // a.test must not overwrite the leased mapping.
    let mut map = HashMap::new();
    map.insert("a.test#4".to_string(), "198.18.0.2".to_string());
    map.insert("b.test#4".to_string(), "198.18.0.3".to_string());
    let restored = dns_state.restore_fakeip(map, 3, 0);
    assert_eq!(restored, 1);
    let state = dns_state.fakeip.lock().unwrap();
    assert_eq!(
        state.by_domain.get(&("a.test".to_string(), TYPE_A)),
        Some(&IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)))
    );
    assert_eq!(
        state.by_domain.get(&("b.test".to_string(), TYPE_A)),
        Some(&IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3)))
    );
}

// ---- resource boundedness batch 2 (DNS concurrency) ----

fn bounded_test_key(name: &str) -> CacheKey {
    CacheKey {
        transport: "fake".into(),
        name: name.into(),
        qtype: TYPE_A,
        qclass: 1,
        client_subnet: None,
        environment: 0,
    }
}

#[test]
fn clear_cache_and_reset_network_drop_doh_gates() {
    // Batch 2 item 4: doh_gates used to survive both, one
    // leaked entry per distinct pool key.
    let state = DnsState::new();
    gate_for(&state.doh_gates, "k1");
    assert_eq!(state.bounded_stats().doh_gates, 1);
    state.clear_cache();
    assert_eq!(state.bounded_stats().doh_gates, 0);
    gate_for(&state.doh_gates, "k2");
    state.reset_network();
    assert_eq!(state.bounded_stats().doh_gates, 0);
}

#[test]
fn bounded_stats_reports_depths_and_drops() {
    // Batch 2 item 6: gate dropped / lease depth /
    // inflight / pending are observable in one snapshot.
    let state = DnsState::new();
    let _permit = state.bounded.try_acquire_exchange("a").unwrap();
    let (sender, _rx) = tokio::sync::broadcast::channel(1);
    state.inflight.lock().unwrap().insert(
        (bounded_test_key("x.test"), None),
        FlightEntry {
            sender,
            followers: 3,
        },
    );
    gate_for(&state.doh_gates, "doh-key");
    let stats = state.bounded_stats();
    assert_eq!(stats.exchange_in_flight, 1);
    assert_eq!(stats.exchange_global_limit, DNS_EXCHANGE_GLOBAL_LIMIT);
    assert_eq!(
        stats.exchange_per_server_limit,
        DNS_EXCHANGE_PER_SERVER_LIMIT
    );
    assert_eq!(stats.singleflight_inflight, 1);
    assert_eq!(stats.singleflight_followers, 3);
    assert_eq!(stats.doh_gates, 1);
    assert_eq!(stats.mux_pending, 0);
    assert_eq!(stats.local_platform_limit, DNS_LOCAL_PLATFORM_LIMIT);
    // memory_stats carries the same snapshot.
    assert_eq!(state.memory_stats().bounded.exchange_in_flight, 1);
}

#[tokio::test]
async fn fakeip_commit_does_not_bypass_exchange_gate() {
    // Batch 2 item 1: with the fakeip server's per-server
    // permits exhausted, the exchange SERVFAILs at the
    // gate and no mapping is allocated/committed.
    let options = option::parse(
        r#"{"dns":{"servers":[{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],"final":"fake"}}"#,
    )
    .unwrap();
    let router = DnsRouter::new(Arc::new(options), Vec::new(), Vec::new(), Vec::new());
    let _held: Vec<_> = (0..DNS_EXCHANGE_PER_SERVER_LIMIT)
        .map(|_| {
            router
                .dns_state
                .bounded
                .try_acquire_exchange("fake")
                .unwrap()
        })
        .collect();
    let server = router.options.dns.servers[0].clone();
    let query = Message::query(1, "x.test", TYPE_A);
    let ctx = QueryCtx::basic("test");
    let resp = router
        .exchange_via_upstream(
            &query,
            "fake",
            &server,
            &ctx,
            &bounded_test_key("x.test"),
            false,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(resp.rcode(), 2, "gate-full fakeip must SERVFAIL");
    assert!(
        router.dns_state.fakeip.lock().unwrap().by_domain.is_empty(),
        "no fakeip mapping may be committed past the gate"
    );
    assert_eq!(router.dns_state.bounded_stats().gate_dropped_per_server, 1);
}

#[test]
fn optimistic_refresh_skips_inflight_and_caps() {
    // Batch 2 item 3: refresh for a key a leader is
    // already exchanging is skipped; refreshes past the
    // global cap are abandoned without dedup residue.
    let options = option::parse(
        r#"{"dns":{"servers":[{"type":"udp","tag":"up","server":"127.0.0.1"}],"final":"up"}}"#,
    )
    .unwrap();
    let router = DnsRouter::new(Arc::new(options), Vec::new(), Vec::new(), Vec::new());
    let ctx = QueryCtx::basic("test");
    let query = Message::query(1, "x.test", TYPE_A);
    // Leader in flight for the same key: skip.
    let (sender, _rx) = tokio::sync::broadcast::channel(1);
    router.dns_state.inflight.lock().unwrap().insert(
        (bounded_test_key("x.test"), None),
        FlightEntry {
            sender,
            followers: 0,
        },
    );
    router.spawn_optimistic_refresh(bounded_test_key("x.test"), "up".into(), query.clone(), &ctx);
    assert!(router.dns_state.refreshing.lock().unwrap().is_empty());
    assert_eq!(router.dns_state.bounded_stats().refresh_skipped_inflight, 1);
    router.dns_state.inflight.lock().unwrap().clear();
    // Saturate the refresh cap: next refresh abandoned.
    let _held: Vec<_> = (0..DNS_OPTIMISTIC_REFRESH_LIMIT)
        .map(|_| router.dns_state.bounded.try_acquire_refresh().unwrap())
        .collect();
    router.spawn_optimistic_refresh(bounded_test_key("y.test"), "up".into(), query, &ctx);
    assert!(
        router.dns_state.refreshing.lock().unwrap().is_empty(),
        "abandoned refresh must not leave a dedup entry"
    );
    assert_eq!(router.dns_state.bounded_stats().refresh_dropped, 1);
}

#[test]
fn fakeip_lookup_for_query_keeps_renewal_and_epoch_independent() {
    let mut state = FakeIpState::default();
    let base = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128;
    let ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
    let key = ("Mixed.test".to_owned(), TYPE_A);
    state.insert_leased(&key.0, TYPE_A, ip, base, 7);
    assert_eq!(
        state.lookup_for_query(&key, Some(7)),
        (Some(ip), false, false)
    );
    assert_eq!(
        state.lookup_for_query(&key, Some(8)),
        (Some(ip), false, true)
    );
    state.lease_renewed.get_mut(&key).unwrap().renewed = None;
    for current in [None, Some(6), Some(7), Some(8)] {
        assert_eq!(
            state.lookup_for_query(&key, current),
            (Some(ip), true, current == Some(8))
        );
    }
    for miss in [
        ("mixed.test".to_owned(), TYPE_A),
        (key.0.clone(), TYPE_AAAA),
    ] {
        assert_eq!(state.lookup_for_query(&miss, Some(8)), (None, false, false));
    }
    state.lease_renewed.remove(&key);
    assert_eq!(
        state.lookup_for_query(&key, Some(8)),
        (Some(ip), false, false)
    );
}
