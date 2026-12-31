use super::*;

fn test_key(transport: &str, name: &str) -> CacheKey {
    CacheKey {
        transport: transport.into(),
        name: name.into(),
        qtype: TYPE_A,
        qclass: 1,
        client_subnet: None,
        environment: 0,
    }
}

fn a_response(name: &str, ttl: u32, ips: &[(u8, u8, u8, u8)]) -> Message {
    let mut resp = Message::query(1, name, TYPE_A).response_to(0);
    for ip in ips {
        resp.answers
            .push(Record::a(name, ttl, Ipv4Addr::new(ip.0, ip.1, ip.2, ip.3)));
    }
    resp
}

#[test]
fn cache_key_components_and_persistent_form() {
    // Stage-1 D13/D14: transport tag, qclass, ECS and
    // environment all split entries.
    let base = test_key("a", "example.com");
    let mut other = base.clone();
    other.transport = "b".into();
    assert_ne!(base, other);
    let mut other = base.clone();
    other.qclass = 3;
    assert_ne!(base, other);
    let mut other = base.clone();
    other.client_subnet = Some("1.2.3.0/24".into());
    assert_ne!(base, other);
    let mut other = base.clone();
    other.environment = 7;
    assert_ne!(base, other);
    // Persistent roundtrip (dns/client.go
    // persistentName): subnet/environment survive, qclass
    // is not persisted upstream and restores as IN.
    let mut full = base.clone();
    full.qclass = 3;
    full.client_subnet = Some("2001:db8::/32".into());
    full.environment = 42;
    let restored = parse_persistent_cache_key(
        &full.persistent_name(),
        &full.persistent_qname(),
        full.qtype,
    )
    .unwrap();
    assert_eq!(restored.transport, full.transport);
    assert_eq!(restored.name, full.name);
    assert_eq!(restored.qtype, full.qtype);
    assert_eq!(restored.qclass, 1);
    assert_eq!(restored.client_subnet, full.client_subnet);
    assert_eq!(restored.environment, full.environment);
    // Plain bucket name restores with defaults; the
    // empty-transport form drops.
    let plain = parse_persistent_cache_key("a", "example.com.", 28).unwrap();
    assert_eq!(plain.transport, "a");
    assert_eq!(plain.name, "example.com");
    assert_eq!(plain.qtype, 28);
    assert_eq!(parse_persistent_cache_key("", "example.com.", 1), None);
}

#[test]
fn client_subnet_normalization_and_message_ecs() {
    assert_eq!(
        normalize_client_subnet("1.2.3.4").as_deref(),
        Some("1.2.3.4/32")
    );
    assert_eq!(
        normalize_client_subnet("1.2.3.4/24").as_deref(),
        Some("1.2.3.0/24")
    );
    assert_eq!(
        normalize_client_subnet("2001:db8::1/32").as_deref(),
        Some("2001:db8::/32")
    );
    assert_eq!(normalize_client_subnet("1.2.3.4/33"), None);
    // ECS already on the query feeds the key when nothing
    // is configured (clientSubnetFromMessage).
    let mut query = Message::query(1, "example.com", TYPE_A);
    query.edns = Some(Edns {
        udp_size: 1232,
        options: vec![(8, ecs_option("1.2.3.0/24").unwrap())],
        ..Default::default()
    });
    assert_eq!(
        client_subnet_from_message(&query).as_deref(),
        Some("1.2.3.0/24")
    );
    assert_eq!(
        client_subnet_from_message(&Message::query(1, "x.test", TYPE_A)),
        None
    );
    // Only simple requests are cacheable: ECS-only OPT is
    // simple, the DO bit is not.
    assert!(is_simple_request(&query));
    let mut do_query = query.clone();
    do_query.edns.as_mut().unwrap().flags = 0x8000;
    assert!(!is_simple_request(&do_query));
    // EDNS0 TCP keepalive (official d649db1): present it
    // makes the request non-simple (cache bypass); after
    // stripping, the same query is cacheable again, and
    // set_tcp_keepalive re-adds exactly one option.
    let mut ka_query = Message::query(2, "example.com", TYPE_A);
    set_tcp_keepalive(&mut ka_query, Duration::from_secs(10));
    assert!(!is_simple_request(&ka_query));
    assert!(strip_tcp_keepalive(&mut ka_query));
    assert!(is_simple_request(&ka_query));
    assert!(!strip_tcp_keepalive(&mut ka_query));
    set_tcp_keepalive(&mut ka_query, Duration::from_secs(10));
    set_tcp_keepalive(&mut ka_query, Duration::from_secs(5));
    let options = &ka_query.edns.as_ref().unwrap().options;
    assert_eq!(options.len(), 1);
    assert_eq!(options[0], (EDNS0_TCP_KEEPALIVE, vec![0, 50]));
}

#[test]
fn environment_hash_and_finish_key() {
    assert_eq!(environment_hash(&[], 0), 0);
    assert_eq!(environment_hash(&[], 7), 7);
    let one = environment_hash(&["192.168.1.1".into()], 0);
    assert_ne!(one, 0);
    assert_ne!(one, environment_hash(&["192.168.0.1".into()], 0));
    assert_ne!(one, environment_hash(&["192.168.1.1".into()], 9));
    assert_ne!(
        environment_hash(&["a".into(), "b".into()], 0),
        environment_hash(&["ab".into()], 0)
    );
    // Unknown environment adopts the store-time one; a
    // changed known environment refuses the store.
    let key = test_key("dhcp", "example.com");
    assert_eq!(finish_cache_key(&key, 9).unwrap().environment, 9);
    let mut known = key.clone();
    known.environment = 9;
    assert!(finish_cache_key(&known, 9).is_some());
    assert!(finish_cache_key(&known, 10).is_none());
}

#[test]
fn ttl_computation_and_min_max_order() {
    // D15/D17: smallest positive TTL across sections,
    // zero-TTL records do not pin the entry to 0.
    let mut resp = a_response("example.com", 300, &[(1, 2, 3, 4)]);
    resp.authority.push(Record {
        name: "example.com".into(),
        rtype: 2,
        class: 1,
        ttl: 60,
        rdata: vec![0],
    });
    resp.additional.push(Record {
        name: "ns.example.com".into(),
        rtype: TYPE_A,
        class: 1,
        ttl: 0,
        rdata: vec![5, 6, 7, 8],
    });
    assert_eq!(compute_time_to_live(&resp), 60);
    // NXDOMAIN: SOA negative TTL is min(SOA TTL, minimum).
    let mut nx = Message::query(1, "nope.example", TYPE_A).response_to(3);
    let mut soa_rdata = vec![0u8; 20];
    soa_rdata[16..].copy_from_slice(&120u32.to_be_bytes());
    nx.authority.push(Record {
        name: "example".into(),
        rtype: 6,
        class: 1,
        ttl: 3600,
        rdata: soa_rdata,
    });
    assert_eq!(compute_time_to_live(&nx), 120);
    // Empty answer without SOA computes 0, min rescues it.
    let empty = Message::query(1, "example.com", TYPE_A).response_to(0);
    assert_eq!(compute_time_to_live(&empty), 0);
    assert_eq!(effective_cache_ttl(&empty, 30, 0, None), 30);
    // Order: floor at min, cap at max, min>max raises max,
    // rewrite_ttl overrides both.
    assert_eq!(effective_cache_ttl(&resp, 100, 0, None), 100);
    assert_eq!(effective_cache_ttl(&resp, 0, 30, None), 30);
    assert_eq!(effective_cache_ttl(&resp, 100, 30, None), 100);
    assert_eq!(effective_cache_ttl(&resp, 100, 30, Some(7)), 7);
    // Normalization touches every section.
    normalize_ttl(&mut resp, 45);
    assert!(resp.answers.iter().all(|rr| rr.ttl == 45));
    assert!(resp.authority.iter().all(|rr| rr.ttl == 45));
    assert!(resp.additional.iter().all(|rr| rr.ttl == 45));
}

#[test]
fn cache_load_ttl_decrement_stale_and_expire() {
    // D16/D19: remaining-TTL rewrite, stale = 1 inside the
    // optimistic window, removal past it.
    let state = DnsState::new();
    let key = test_key("a", "example.com");
    let now = Instant::now();
    state.cache_store(
        &key,
        a_response("example.com", 300, &[(1, 2, 3, 4)]),
        300,
        1024,
        now,
    );
    let (resp, stale) = state
        .cache_load(
            &key,
            now + Duration::from_secs(61),
            false,
            None,
            true,
            false,
        )
        .unwrap();
    assert!(!stale);
    assert_eq!(resp.answers[0].ttl, 239);
    // Stored message keeps its normalized TTL.
    let (resp, _) = state
        .cache_load(&key, now, false, None, true, false)
        .unwrap();
    assert_eq!(resp.answers[0].ttl, 300);
    // Expired but inside the optimistic window: stale, TTL 1.
    let (resp, stale) = state
        .cache_load(
            &key,
            now + Duration::from_secs(301),
            false,
            Some(Duration::from_secs(3600)),
            true,
            false,
        )
        .unwrap();
    assert!(stale);
    assert_eq!(resp.answers[0].ttl, 1);
    // disable_optimistic_cache: not served, entry kept.
    assert!(state
        .cache_load(
            &key,
            now + Duration::from_secs(301),
            false,
            Some(Duration::from_secs(3600)),
            false,
            false,
        )
        .is_none());
    assert!(state
        .cache_load(
            &key,
            now + Duration::from_secs(302),
            false,
            Some(Duration::from_secs(3600)),
            true,
            false,
        )
        .is_some());
    // Past the window (or no window): removed.
    assert!(state
        .cache_load(
            &key,
            now + Duration::from_secs(300 + 3601),
            false,
            Some(Duration::from_secs(3600)),
            true,
            false,
        )
        .is_none());
    state.cache_store(
        &key,
        a_response("example.com", 10, &[(1, 2, 3, 4)]),
        10,
        1024,
        now,
    );
    assert!(state
        .cache_load(
            &key,
            now + Duration::from_secs(11),
            false,
            None,
            true,
            false,
        )
        .is_none());
    // disable_expire serves stored TTLs forever.
    state.cache_store(
        &key,
        a_response("example.com", 10, &[(1, 2, 3, 4)]),
        10,
        1024,
        now,
    );
    let (resp, stale) = state
        .cache_load(
            &key,
            now + Duration::from_secs(86_400),
            true,
            None,
            true,
            false,
        )
        .unwrap();
    assert!(!stale);
    assert_eq!(resp.answers[0].ttl, 10);
    // TTL 0 stores nothing, even for disable_expire.
    let zero = test_key("a", "zero.example");
    state.cache_store(
        &zero,
        a_response("zero.example", 0, &[(1, 2, 3, 4)]),
        0,
        1024,
        now,
    );
    assert!(state
        .cache_load(&zero, now, true, None, true, false)
        .is_none());
}

#[test]
fn cache_lru_capacity_floor_and_eviction() {
    // D18: capacity floor 1024, LRU (not earliest-expiry)
    // eviction.
    assert_eq!(cache_capacity(None), 1024);
    assert_eq!(cache_capacity(Some(0)), 1024);
    assert_eq!(cache_capacity(Some(10)), 1024);
    assert_eq!(cache_capacity(Some(4096)), 4096);
    let mut lru: LruCache<String, u32> = LruCache::new(3);
    lru.insert("a".into(), 1);
    lru.insert("b".into(), 2);
    lru.insert("c".into(), 3);
    // Touch a: b becomes least recently used.
    assert_eq!(lru.get_mut(&"a".to_string()), Some(&mut 1));
    lru.insert("d".into(), 4);
    assert_eq!(lru.len(), 3);
    assert!(lru.peek(&"b".to_string()).is_none());
    assert!(lru.peek(&"a".to_string()).is_some());
    // Reinserting an existing key refreshes its position.
    lru.insert("c".into(), 30);
    lru.insert("e".into(), 5);
    assert!(lru.peek(&"a".to_string()).is_none());
    assert_eq!(lru.peek(&"c".to_string()), Some(&30));
}

#[test]
fn round_robin_families_rotate_independently() {
    // D20: A and AAAA rotate on their own counters, the
    // stored order never changes.
    let state = DnsState::new();
    let key = test_key("a", "example.com");
    let now = Instant::now();
    let mut resp = Message::query(1, "example.com", TYPE_A).response_to(0);
    for last in [1u8, 2, 3] {
        resp.answers
            .push(Record::a("example.com", 300, Ipv4Addr::new(10, 0, 0, last)));
    }
    for last in [1u8, 2] {
        resp.answers.push(Record::aaaa(
            "example.com",
            300,
            Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]),
        ));
    }
    state.cache_store(&key, resp, 300, 1024, now);
    let order = |resp: &Message| -> Vec<String> {
        resp.answers
            .iter()
            .map(|rr| rr.ip().unwrap().to_string())
            .collect()
    };
    let (first, _) = state
        .cache_load(&key, now, false, None, true, true)
        .unwrap();
    assert_eq!(
        order(&first),
        ["10.0.0.3", "10.0.0.1", "10.0.0.2", "::2", "::1"]
    );
    let (second, _) = state
        .cache_load(&key, now, false, None, true, true)
        .unwrap();
    assert_eq!(
        order(&second),
        ["10.0.0.2", "10.0.0.3", "10.0.0.1", "::1", "::2"]
    );
    let (third, _) = state
        .cache_load(&key, now, false, None, true, true)
        .unwrap();
    assert_eq!(
        order(&third),
        ["10.0.0.1", "10.0.0.2", "10.0.0.3", "::2", "::1"]
    );
    // Without round_robin the stored order comes back as-is
    // (rotation never rewrote storage).
    let (plain, _) = state
        .cache_load(&key, now, false, None, true, false)
        .unwrap();
    assert_eq!(
        order(&plain),
        ["10.0.0.1", "10.0.0.2", "10.0.0.3", "::1", "::2"]
    );
}

#[test]
fn reverse_mapping_ttl_lru_and_no_shorten() {
    // D22: TTL expiry, same-domain lifetime never
    // shortened, LRU bound 1024.
    let state = DnsState::new();
    let now = Instant::now();
    let ip: IpAddr = "1.2.3.4".parse().unwrap();
    state.record_reverse_at(ip, "example.com", Duration::from_secs(300), now);
    assert_eq!(
        state.reverse_lookup_at(ip, now + Duration::from_secs(10)),
        Some("example.com".into())
    );
    // A later hit with less remaining TTL must not shorten.
    state.record_reverse_at(
        ip,
        "example.com",
        Duration::from_secs(60),
        now + Duration::from_secs(10),
    );
    assert_eq!(
        state.reverse_lookup_at(ip, now + Duration::from_secs(100)),
        Some("example.com".into())
    );
    // Expiry removes it.
    assert_eq!(
        state.reverse_lookup_at(ip, now + Duration::from_secs(301)),
        None
    );
    // A different domain replaces immediately.
    state.record_reverse_at(ip, "other.example", Duration::from_secs(60), now);
    assert_eq!(
        state.reverse_lookup_at(ip, now),
        Some("other.example".into())
    );
    // Capacity: 1025 inserts evict the least recent.
    for i in 0..1025u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
        state.record_reverse_at(ip, "bulk.example", Duration::from_secs(300), now);
    }
    assert_eq!(
        state.reverse_lookup_at(IpAddr::V4(Ipv4Addr::from(0x0a00_0000)), now),
        None
    );
    assert_eq!(
        state.reverse_lookup_at(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + 1024)), now),
        Some("bulk.example".into())
    );
}

#[test]
fn https_hint_addresses_for_reverse_mapping() {
    // adapter.AppendDNSRecordAddresses: HTTPS hints count.
    let mut rdata = vec![0, 1, 0];
    rdata.extend_from_slice(&[0, 4, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    rdata.extend_from_slice(&[0, 6, 0, 16]);
    rdata.extend_from_slice(&[0u8; 15]);
    rdata.push(1);
    let record = Record {
        name: "example.com".into(),
        rtype: 65,
        class: 1,
        ttl: 300,
        rdata,
    };
    assert_eq!(
        record_addresses(&record),
        vec![
            "1.2.3.4".parse::<IpAddr>().unwrap(),
            "5.6.7.8".parse::<IpAddr>().unwrap(),
            "::1".parse::<IpAddr>().unwrap(),
        ]
    );
}

#[test]
fn cache_key_name_case_and_stale_restore() {
    // D14 residual: newCacheKey embeds the Question
    // as-is, so name case splits entries (and persistent
    // qnames keep case).
    let lower = test_key("a", "example.com");
    let upper = test_key("a", "Example.COM");
    assert_ne!(lower, upper);
    assert_eq!(upper.persistent_qname(), "Example.COM.");
    let restored =
        parse_persistent_cache_key(&upper.persistent_name(), &upper.persistent_qname(), 1).unwrap();
    assert_eq!(restored.name, "Example.COM");

    // D19 residual: a persisted entry restored with a
    // past expiry (expired inside the optimistic window
    // across a restart) serves stale with TTL 1; past
    // the window it is dropped.
    let state = DnsState::new();
    let key = test_key("a", "stale.example");
    let now = Instant::now();
    state.restore_dns_cache(
        key.clone(),
        now - Duration::from_secs(60),
        a_response("stale.example", 300, &[(1, 2, 3, 4)]),
        1024,
    );
    let (resp, stale) = state
        .cache_load(
            &key,
            now,
            false,
            Some(Duration::from_secs(3600)),
            true,
            false,
        )
        .unwrap();
    assert!(stale);
    assert_eq!(resp.answers[0].ttl, 1);
    // disable_expire serves the restored expired entry
    // with its stored TTLs.
    let (resp, stale) = state
        .cache_load(&key, now, true, None, true, false)
        .unwrap();
    assert!(!stale);
    assert_eq!(resp.answers[0].ttl, 300);
}

#[test]
fn cache_lru_order_survives_compaction_and_reinsertion() {
    let mut lru = LruCache::new(3);
    for key in 0..3 {
        lru.insert(key, key);
    }

    // Alternate keys across repeated explicit compactions and mutate
    // the values through the returned borrow.
    for i in 0..5000 {
        *lru.get_mut(&(i % 2)).unwrap() += 1;
        assert!(lru.get_mut(&3).is_none());
        if i % 257 == 0 {
            lru.compact();
        }
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.map.back().unwrap().0, &(i % 2));
    }
    assert_eq!(lru.peek(&0), Some(&2500));
    assert_eq!(lru.peek(&1), Some(&2501));
    lru.insert(3, 3);
    assert!(lru.peek(&2).is_none());
    lru.touch(&0);
    lru.set_capacity(2);
    assert!(lru.peek(&1).is_none());
    assert_eq!(lru.remove(&0), Some(2500));
    lru.insert(0, 7);
    for _ in 0..4096 {
        assert_eq!(lru.get_mut(&0), Some(&mut 7));
    }
    lru.insert(4, 4);
    assert_eq!(lru.len(), 2);
    assert!(lru.peek(&3).is_none());
    assert_eq!(lru.peek(&0), Some(&7));
    assert_eq!(lru.peek(&4), Some(&4));
}

#[tokio::test]
async fn cached_hosts_hit_preserves_id_and_protects_entry_from_eviction() {
    let config = r#"{"dns":{"servers":[{"type":"hosts","tag":"h",
        "predefined":{"example.test":["192.0.2.1"]}}],"final":"h"}}"#;
    let engine = engine::Engine::new(option::parse(config).unwrap());
    engine.validate_dns_startup().unwrap();
    let state = &engine.dns_router().dns_state;
    let query = Message::query(1, "example.test", TYPE_A);
    let first = engine.dns_exchange(&query, "test").await.unwrap();
    assert_eq!(first.answers[0].rdata, [192, 0, 2, 1]);
    let key = test_key("h", "example.test");
    let now = Instant::now();
    for i in 1..1024 {
        let name = format!("fill-{i}.test");
        state.cache_store(
            &test_key("h", &name),
            a_response(&name, 300, &[(192, 0, 2, 2)]),
            300,
            1024,
            now,
        );
    }
    for id in [2, 3, 4] {
        let query = Message::query(id, "example.test", TYPE_A);
        let hit = engine.dns_exchange(&query, "test").await.unwrap();
        assert_eq!(hit.id, id);
        assert_eq!(hit.answers[0].rdata, first.answers[0].rdata);
        assert!(hit.answers[0].ttl < first.answers[0].ttl);
    }

    // Case variants use separate cache keys even for the same hosts result.
    let variant = Message::query(5, "Example.test", TYPE_A);
    let fresh = engine.dns_exchange(&variant, "test").await.unwrap();
    assert_eq!(fresh.answers[0].ttl, first.answers[0].ttl);
    let cache = state.cache.lock().unwrap();
    assert_eq!(cache.map.len(), 1024);
    assert_eq!(cache.peek(&key).unwrap().message.id, first.id);
    assert!(cache.peek(&test_key("h", "Example.test")).is_some());
    assert!(cache.peek(&test_key("h", "fill-1.test")).is_none());
}

#[test]
fn cache_consecutive_hits_reuse_the_last_order_record() {
    let mut lru = LruCache::new(2);
    lru.insert(1, "one");
    lru.insert(2, "two");
    lru.touch(&1);
    let storage = lru.storage_estimate();
    for _ in 0..100 {
        assert_eq!(lru.get_mut(&1).as_deref(), Some(&"one"));
        lru.touch(&1);
    }
    assert_eq!(lru.storage_estimate(), storage);
    assert_eq!(lru.map.back(), Some((&1, &"one")));
    lru.insert(3, "three");
    assert_eq!(lru.peek(&1), Some(&"one"));
    assert!(lru.peek(&2).is_none());
    lru.set_capacity(1);
    assert_eq!(lru.len(), 1);
    assert_eq!(lru.peek(&3), Some(&"three"));
}

#[test]
fn cache_hits_relink_without_cloning_or_retaining_removed_keys() {
    // A non-Clone key catches accidental per-hit copies at compile time.
    #[derive(PartialEq, Eq, Hash)]
    struct Key(Arc<String>);
    let a = Key(Arc::new("a.test".into()));
    let b = Key(Arc::new("b.test".into()));
    let mut cache = LruCache::new(8);
    cache.insert(Key(a.0.clone()), 1);
    cache.insert(Key(b.0.clone()), 2);
    let bytes = cache.storage_estimate();
    for _ in 0..8192 {
        cache.touch(&a);
        assert_eq!(*cache.get_mut(&b).unwrap(), 2);
        assert_eq!(cache.peek(&a), Some(&1));
    }
    assert_eq!(cache.storage_estimate(), bytes);
    assert_eq!(Arc::strong_count(&a.0), 2);
    cache.set_capacity(0);
    assert_eq!(cache.len(), 1);
    assert_eq!(Arc::strong_count(&a.0), 1);
    assert_eq!(cache.remove(&b), Some(2));
    assert_eq!(Arc::strong_count(&b.0), 1);
    cache.clear();
    assert_eq!(cache.storage_estimate(), 0);
    assert_eq!(cache.capacity, 1);
}

#[test]
fn cache_lru_matches_reference_during_churn() {
    let mut lru = LruCache::new(12);
    let mut order = Vec::<(u32, u32)>::new();
    let mut seed = 82u32;
    let mut capacity = 12;
    for i in 0..16384 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let key = (seed >> 16) % 29;
        let at = order.iter().position(|&(k, _)| k == key);
        match seed % 19 {
            0 => {
                capacity = ((seed >> 8) % 24) as usize;
                lru.set_capacity(capacity);
                capacity = capacity.max(1);
            }
            1 => lru.compact(),
            2 | 3 => assert_eq!(lru.remove(&key), at.map(|p| order.remove(p).1)),
            4 => assert_eq!(lru.peek(&key).copied(), at.map(|p| order[p].1)),
            5..=10 => {
                if seed & 1 == 0 {
                    lru.touch(&key);
                } else {
                    assert_eq!(
                        lru.get_mut(&key).as_deref().copied(),
                        at.map(|p| order[p].1)
                    );
                }
                if let Some(p) = at {
                    let pair = order.remove(p);
                    order.push(pair);
                }
            }
            _ => {
                if let Some(p) = at {
                    order.remove(p);
                }
                lru.insert(key, i);
                order.push((key, i));
            }
        }
        if order.len() > capacity {
            order.drain(..order.len() - capacity);
        }
        assert!(lru
            .map
            .iter()
            .map(|(&k, &v)| (k, v))
            .eq(order.iter().copied()));
    }
}

#[test]
fn cache_expiration_wave_releases_spare_nodes() {
    let mut lru = LruCache::new(1024);
    for i in 0..1024 {
        lru.insert(i, i);
    }
    let peak = lru.map.capacity();
    for i in 0..1000 {
        assert_eq!(lru.remove(&i), Some(i));
    }
    assert!(lru.map.capacity() <= peak / 4);
    assert_eq!(lru.map.front(), Some((&1000, &1000)));
    assert_eq!(lru.map.back(), Some((&1023, &1023)));
    assert_eq!(lru.capacity, 1024);
}

#[test]
fn cache_clear_releases_response_and_reverse_storage() {
    let state = DnsState::new();
    let now = Instant::now();
    for i in 1..128 {
        let name = format!("fill-{i}.test");
        state.cache_store(
            &test_key("h", &name),
            a_response(&name, 60, &[(192, 0, 2, i)]),
            60,
            1024,
            now,
        );
        state.reverse.lock().unwrap().insert(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)),
            ReverseEntry {
                domain: name,
                expiry: now + Duration::from_secs(60),
            },
        );
    }
    let before = state.memory_stats();
    assert!(before.cache_bytes_estimate > 0);
    let report = state.clear_memory_caches();
    assert_eq!((report.cache_entries, report.reverse_entries), (127, 127));
    assert_eq!(report.released_bytes_estimate, before.cache_bytes_estimate);
    assert_eq!(state.memory_stats().cache_bytes_estimate, 0);
}

#[tokio::test]
async fn completed_leader_after_clear_preserves_replacement_flight() {
    use tokio::{net::UdpSocket, time::timeout};

    async fn receive(socket: &UdpSocket) -> (Message, SocketAddr) {
        let mut buf = [0; 1024];
        let (size, peer) = socket.recv_from(&mut buf).await.unwrap();
        (Message::decode(&buf[..size]).unwrap(), peer)
    }

    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = format!(
        r#"{{"dns":{{"servers":[{{"type":"udp","tag":"up","server":"127.0.0.1","server_port":{}}}],
        "final":"up","timeout":"5s"}}}}"#,
        upstream.local_addr().unwrap().port()
    );
    let engine = engine::Engine::new(option::parse(&config).unwrap());
    let state = &engine.dns_router().dns_state;
    let start = |id| {
        let engine = engine.clone();
        tokio::spawn(async move {
            let query = Message::query(id, "rotate.test", TYPE_A);
            engine.dns_exchange(&query, "in").await.unwrap()
        })
    };

    // Receiving each datagram is a barrier. Both leaders are outstanding
    // before the old one finishes, with no sleeps or ordering guesses.
    timeout(Duration::from_secs(3), async {
        let old = start(11);
        let (first, a) = receive(&upstream).await;
        state.clear_cache();
        let replacement = start(12);
        let (second, b) = receive(&upstream).await;
        let channel = state
            .inflight
            .lock()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .sender
            .clone();

        upstream
            .send_to(&first.response_to(2).encode(), a)
            .await
            .unwrap();
        let failed = old.await.unwrap();
        assert_eq!((failed.id, failed.rcode()), (11, 2));
        assert!(state
            .inflight
            .lock()
            .unwrap()
            .values()
            .any(|s| s.sender.same_channel(&channel)));

        let follower = start(13);
        tokio::select! {
            _ = receive(&upstream) => panic!("follower sent a duplicate upstream query"),
            _ = async {
                while channel.receiver_count() == 0 {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        let reply = a_response("rotate.test", 30, &[(192, 0, 2, 12)]);
        let mut response = second.response_to(0);
        response.answers = reply.answers;
        upstream.send_to(&response.encode(), b).await.unwrap();
        for (id, task) in [(12, replacement), (13, follower)] {
            let message = task.await.unwrap();
            assert_eq!(message.id, id);
            assert_eq!(message.answers[0].rdata, [192, 0, 2, 12]);
        }
        assert!(state.inflight.lock().unwrap().is_empty());
    })
    .await
    .expect("replacement flight did not finish");
}

#[test]
fn batch114_fakeip_recovery_preserves_live_reverse_owner() {
    let state = DnsState::new();
    let ip = "198.18.0.2".parse().unwrap();
    state
        .fakeip
        .lock()
        .unwrap()
        .insert_leased("live.test", TYPE_A, ip, 0, 9);
    let snapshot = HashMap::from([
        ("stale.test#4".to_string(), "198.18.0.2".to_string()),
        ("wrong.test#6".to_string(), "198.18.0.3".to_string()),
        ("ok.test#4".to_string(), "198.18.0.4".to_string()),
    ]);
    let restored = state.restore_fakeip(snapshot, 4, 0);
    assert_eq!(state.fakeip_reverse(ip).as_deref(), Some("live.test"));
    assert_eq!(restored, 1);
    let f = state.fakeip.lock().unwrap();
    assert_eq!(
        (f.by_ip.len(), f.by_domain.len(), f.lease_renewed.len()),
        (2, 2, 2)
    );
    assert!(f.lease_renewed[&("ok.test".into(), TYPE_A)]
        .renewed
        .is_none());
}

#[test]
fn batch114_fakeip_full_ipv6_last_usable_and_wrap() {
    let mut state = FakeIpState {
        next6: u128::MAX - 2,
        ..Default::default()
    };
    assert_eq!(
        state.allocate("last.test", TYPE_AAAA, 0, 0, 128),
        IpAddr::V6(Ipv6Addr::from(u128::MAX - 1))
    );
    assert_eq!(
        state.allocate("next.test", TYPE_AAAA, 0, 0, 128),
        IpAddr::V6(Ipv6Addr::from(2u128))
    );
}

#[test]
fn dashboard_observation_is_read_only_and_bounded() {
    let state = DnsState::new();
    assert_eq!(state.last_exchange_sample(), None);
    state.observe_exchange(Duration::ZERO, true);
    assert_eq!(state.last_exchange_sample(), Some((0, true)));
    state.observe_exchange(Duration::from_millis(28), false);
    assert_eq!(state.last_exchange_sample(), Some((28, false)));
    for i in 0..132 {
        let name = format!("entry{i}.example");
        state.cache_store(
            &test_key("test", &name),
            a_response(&name, 90, &[(192, 0, 2, 1)]),
            90,
            132,
            Instant::now(),
        );
    }
    let (total, rows) = state.inspect_cache(0, usize::MAX);
    assert_eq!(total, 132);
    assert_eq!(rows.len(), 128);
    assert_eq!(rows[0].name, "entry131.example");
    assert_eq!(rows[0].answers[0].to_string(), "192.0.2.1");
    assert!(rows[0].ttl <= 90);
    assert_eq!(state.inspect_cache(128, 128).1.len(), 4);
    assert!(state.inspect_cache(0, 0).1.is_empty());
    // Reading the least recently used key does not save it from eviction.
    state.cache_store(
        &test_key("test", "next.example"),
        a_response("next.example", 90, &[]),
        90,
        132,
        Instant::now(),
    );
    assert_eq!(state.inspect_cache(131, 1).1[0].name, "entry1.example");
    state.clear_cache();
    assert_eq!(state.inspect_cache(0, 1).0, 0);
}
