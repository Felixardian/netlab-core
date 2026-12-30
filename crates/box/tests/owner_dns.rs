// A host spy on the same entry used by tun/mod.rs. No Android or external DNS required.
use adapter::DialContext;
use common::{HostEnvironment, Target, TargetMeta};
use singbox::dns::{Message, TYPE_A, TYPE_AAAA};
use singbox::Engine;
use std::sync::{Arc, Mutex};

fn flow(network: &str, dst: &str, port: u16) -> Target {
    Target {
        host: dst.into(),
        port,
        network: network.into(),
        inbound: "tun-in".into(),
        meta: TargetMeta {
            source_ip: Some("172.18.0.1".parse().unwrap()),
            source_port: Some(42123),
            protocol: Some("dns".into()),
            ..Default::default()
        },
    }
}

fn engine(find: bool, by_package: bool) -> Arc<Engine> {
    let mut config = serde_json::json!({
        "dns": {
            "servers": [{"type":"hosts","tag":"local","predefined":{
                "alpha.test":["192.0.2.10","2001:db8::10"],
                "beta.test":["192.0.2.11","2001:db8::11"]
            }}],
            "rules":[{"domain_suffix":"test","server":"local"},{"action":"reject"}],
            "final":"local"
        },
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"find_process":find,"final":"direct"}
    });
    if by_package {
        config["dns"]["rules"][0]["package_name"] = "org.example.test".into();
    }
    let engine = Engine::new(option::parse(&config.to_string()).unwrap());
    engine.set_platform_host(true);
    engine
}

async fn query(e: &Arc<Engine>, f: &Target, name: &str, qtype: u16) -> Message {
    let wire = Message::query(42, name, qtype).encode();
    let out = e.dns_exchange_for_flow(&wire, f).await.unwrap();
    Message::decode(&out).unwrap()
}

#[tokio::test]
async fn owner_sees_dns_endpoint_not_question_udp_and_tcp() {
    for (network, proto, dst, port) in [
        ("udp", 17, "172.18.0.2", 53),
        ("tcp", 6, "2001:db8::53", 5353),
    ] {
        let e = engine(true, false);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let calls = seen.clone();
        e.set_owner_finder(Some(Arc::new(move |p, src, sp, dest, dp| {
            calls
                .lock()
                .unwrap()
                .push((p, src.to_owned(), sp, dest.to_owned(), dp));
            None
        })));
        let mut f = flow(network, dst, port);
        if network == "tcp" {
            f.meta.source_ip = Some("2001:db8::1".parse().unwrap());
        }
        for (q, t) in [("alpha.test", TYPE_A), ("beta.test", TYPE_AAAA)] {
            let answer = query(&e, &f, q, t).await;
            assert_eq!(answer.answers.len(), 1);
        }
        let calls = seen.lock().unwrap();
        let expected = (
            proto,
            f.meta.source_ip.unwrap().to_string(),
            42123,
            dst.to_owned(),
            port as i32,
        );
        assert!(!calls.is_empty());
        assert!(
            calls.iter().all(|x| *x == expected),
            "expected {expected:?}, got {calls:?}"
        );
    }
}

#[tokio::test]
async fn package_condition_uses_original_tuple_and_still_matches_question() {
    let e = engine(false, true);
    e.set_owner_finder(Some(Arc::new(|_, _, _, dest, dp| {
        (dest == "172.18.0.2" && dp == 53).then(|| adapter::ConnectionOwner {
            user_id: 10001,
            package_names: vec!["org.example.test".into()],
            ..Default::default()
        })
    })));
    let f = flow("udp", "172.18.0.2", 53);
    let answer = query(&e, &f, "alpha.test", TYPE_A).await;
    assert_eq!(answer.answers.len(), 1, "valid package rule missed");
    assert_eq!(query(&e, &f, "else.invalid", TYPE_A).await.rcode(), 5);
}

#[tokio::test]
async fn source_filter_and_find_process_controls() {
    for (find, known, want_calls) in [
        (false, None, false),
        (true, Some("192.0.2.3"), false),
        (true, Some("172.18.0.1"), true),
        (true, None, true),
    ] {
        let e = engine(find, false);
        if let Some(addr) = known {
            e.set_host_environment(HostEnvironment {
                interface_addresses: vec![addr.parse().unwrap()],
                ..Default::default()
            });
        }
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        e.set_owner_finder(Some(Arc::new(move |_, _, _, dest, dp| {
            seen.lock().unwrap().push((dest.to_owned(), dp));
            None
        })));
        let f = flow("udp", "172.18.0.2", 53);
        assert_eq!(query(&e, &f, "alpha.test", TYPE_A).await.answers.len(), 1);
        let calls = calls.lock().unwrap();
        println!("find={find} known={known:?} owner={calls:?}");
        assert_eq!(!calls.is_empty(), want_calls);
    }
}

#[tokio::test]
async fn skip_invalid_dns_owner_tuples_and_preserve_inherited_identity() {
    let e = engine(true, false);
    e.set_owner_finder(Some(Arc::new(|_, _, _, _, _| {
        panic!("no real socket tuple")
    })));
    let mut inherited = flow("udp", "172.18.0.2", 53);
    inherited.meta.package_name = Some("org.example.test".into());
    let mut no_src = flow("udp", "172.18.0.2", 53);
    no_src.meta.source_port = None;
    for f in [
        flow("udp", "proxy.test", 53),
        flow("tcp", "172.18.0.2", 0),
        no_src,
        inherited,
    ] {
        assert_eq!(query(&e, &f, "alpha.test", TYPE_A).await.answers.len(), 1);
    }
    assert_eq!(
        e.dns_exchange(&Message::query(9, "alpha.test", TYPE_A), "in")
            .await
            .unwrap()
            .answers
            .len(),
        1
    );
}

#[test]
fn platform_route_never_resolves_non_socket_targets_for_owner() {
    let e = engine(true, false);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    e.set_owner_finder(Some(Arc::new(move |_, _, _, dst, dp| {
        seen.lock().unwrap().push((dst.to_owned(), dp));
        None
    })));
    for (host, port) in [("proxy.test", 443), ("192.0.2.8", 0), ("192.0.2.8", 443)] {
        let mut f = flow("tcp", host, port);
        f.meta.protocol = None;
        e.route_manager().route_plan(&f, 0, false).unwrap();
    }
    assert_eq!(*calls.lock().unwrap(), vec![("192.0.2.8".to_owned(), 443)]);
}

#[test]
fn batch115_owner_numeric_tuple_negative_cache_and_reset() {
    let e = engine(true, false);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let calls = seen.clone();
    e.set_owner_finder(Some(Arc::new(move |p, _, _, dst, dp| {
        calls.lock().unwrap().push((p, dst.to_string(), dp));
        None
    })));
    let run = |name: &str| {
        let mut t = flow("tcp", name, 443);
        t.meta.protocol = None;
        e.route_manager().route_plan(&t, 0, false).unwrap();
    };
    run("2001:0db8:0000:0000::2");
    run("2001:db8::2");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        [(6, "2001:db8::2".into(), 443)]
    );
    e.reset_network();
    run("2001:db8::2");
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn batch115_my_tun_address_is_local_but_a_neighbour_is_not() {
    let e=Engine::new(option::parse(r#"{"inbounds":[{"type":"tun","tag":"tun-in","address":["192.0.2.1/30"]}],"route":{"find_process":true,"final":"direct"},"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap());
    e.set_platform_host(true);
    e.set_host_environment(HostEnvironment {
        interface_addresses: vec!["198.51.100.1".parse().unwrap()],
        ..Default::default()
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let calls = seen.clone();
    e.set_owner_finder(Some(Arc::new(move |_, src, _, _, _| {
        calls.lock().unwrap().push(src.to_string());
        None
    })));
    for addr in ["192.0.2.1", "192.0.2.2"] {
        let mut t = flow("tcp", "198.51.100.2", 443);
        t.meta.source_ip = Some(addr.parse().unwrap());
        e.route_manager().route_plan(&t, 0, false).unwrap();
    }
    assert_eq!(seen.lock().unwrap().as_slice(), ["192.0.2.1"]);
}

#[test]
fn batch115_full_owner_cache_keeps_recent_hits() {
    let e = engine(true, false);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = calls.clone();
    e.set_owner_finder(Some(Arc::new(move |_, _, _, _, _| {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        None
    })));
    let lookup = |port| {
        let target = flow("tcp", "192.0.2.2", port);
        e.route_manager().route_plan(&target, 0, false).unwrap();
    };
    for port in 1..=256 {
        lookup(port);
    }
    lookup(1);
    lookup(257);
    lookup(1);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 257);
    lookup(2);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 258);
}
