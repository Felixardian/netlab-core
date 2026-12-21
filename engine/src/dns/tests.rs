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
    match parse_dhcp_offer(&offer, 0xdeadbeef) {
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
        parse_dhcp_offer(&offer, 0x1234),
        DhcpParse::Ignore
    ));
    let mut ack = offer.clone();
    ack[242] = 5; // message type ACK
    assert!(matches!(
        parse_dhcp_offer(&ack, 0xdeadbeef),
        DhcpParse::Ignore
    ));
    // Domain-name fallback when no search list.
    let mut bare = offer.clone();
    // strip the 119 option: rebuild without it
    bare.truncate(240);
    bare.extend_from_slice(&[53, 1, 2]);
    bare.extend_from_slice(&[6, 4, 10, 0, 0, 1]);
    bare.extend_from_slice(&[15, 11]);
    bare.extend_from_slice(b"home.lan   ");
    bare.push(255);
    match parse_dhcp_offer(&bare, 0xdeadbeef) {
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
