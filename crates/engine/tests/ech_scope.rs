//! E2: local HTTPS RR exchange and the installed ECH callback. The opaque
//! marker below tests DNS selection only. No TLS handshake is inferred.
use common::{DomainResolver, EchOptions, TlsOptions};
use dns::{Message, Record, TYPE_HTTPS};
use engine::Engine;
use serde_json::json;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

const NAME: &str = "cache.test";
const LIMIT: Duration = Duration::from_secs(3);

#[test]
fn static_ech_rejected_during_construction_for_all_declared_clients() {
    let http = |tag: &str, ech: serde_json::Value| {
        json!({
            "type":"http","tag":tag,"server":"127.0.0.1","server_port":443,
            "tls":{"enabled":true,"ech":ech}
        })
    };
    let config = json!({"outbounds":[
        {"type":"direct","tag":"default"},
        http("bad-inline", json!({"enabled":true,"config":["invalid"]})),
        http("bad-path", json!({"enabled":true,"config_path":"missing\0path"})),
        http("off", json!({"enabled":false,"config":["invalid"]})),
        http("query", json!({"enabled":true,"query_server_name":NAME})),
        http("opaque", json!({"enabled":true,"config":["-----BEGIN ECH CONFIGS-----","AQID","-----END ECH CONFIGS-----"]}))
    ]});
    let options = option::parse(&config.to_string()).unwrap();
    let error = Engine::new(options).construction_error().unwrap();
    assert!(
        error.contains("http[bad-inline]: invalid ECH configs pem"),
        "{error}"
    );
    assert!(
        error.contains("http[bad-path]") && error.contains("read ECH config"),
        "{error}"
    );
    assert_eq!(error.matches("initialize outbound[").count(), 2, "{error}");
}

#[test]
fn query_only_legacy_fields_fail_at_construction_even_when_unselected() {
    let http = |tag: &str, ech: serde_json::Value| {
        json!({
            "type":"http","tag":tag,"server":"127.0.0.1","server_port":443,
            "tls":{"enabled":true,"ech":ech}
        })
    };
    let config = json!({"outbounds":[
        {"type":"direct","tag":"default"},
        http("implicit", json!({"enabled":true,"pq_signature_schemes_enabled":true})),
        http("named", json!({"enabled":true,"query_server_name":NAME,"config":[],
                             "dynamic_record_sizing_disabled":true})),
        http("valid", json!({"enabled":true,"query_server_name":NAME,
                             "pq_signature_schemes_enabled":false})),
        http("disabled", json!({"enabled":false,"dynamic_record_sizing_disabled":true}))
    ]});
    let options = option::parse(&config.to_string()).unwrap();
    let error = Engine::new(options).construction_error().unwrap();
    for (index, tag) in [(1, "implicit"), (2, "named")] {
        let expected = format!("initialize outbound[{index}] http[{tag}]: legacy ECH options");
        assert!(error.contains(&expected), "{error}");
    }
    assert_eq!(error.matches("initialize outbound[").count(), 2, "{error}");
}

struct Lab {
    servers: [UdpSocket; 2],
    engine: Arc<Engine>,
}

impl Lab {
    async fn new(default: bool) -> Self {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = |s: &UdpSocket, tag: &str| {
            json!({
                "type":"udp", "tag":tag, "server":"127.0.0.1", "server_port":s.local_addr().unwrap().port()
            })
        };
        let out = |tag: &str, server: &str| {
            json!({
                "type":"http","version":1,"tag":tag,"domain_resolver":server,
                "server":"127.0.0.1","server_port":443,
                "tls":{"enabled":true,"server_name":"inner.test",
                       "ech":{"enabled":true,"query_server_name":NAME}}
            })
        };
        let mut config = json!({
            "dns":{"disable_cache":true,"servers":[dns(&a,"a"),dns(&b,"b")]},
            "outbounds":[out("one","a"),out("two","b"),out("three","a")]
        });
        if default {
            config["route"] = json!({"default_domain_resolver":"a"});
        }
        let engine = Engine::new(option::parse(&config.to_string()).unwrap());
        assert!(engine.construction_error().is_none());
        Self {
            servers: [a, b],
            engine,
        }
    }

    async fn recv(&self, server: usize) -> (Message, SocketAddr) {
        let mut buf = [0; 2048];
        let (n, addr) = timeout(LIMIT, self.servers[server].recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let query = Message::decode(&buf[..n]).unwrap();
        assert_eq!(query.questions.len(), 1);
        assert_eq!(query.questions[0].qtype, TYPE_HTTPS);
        assert_eq!(query.questions[0].qclass, 1);
        (query, addr)
    }

    async fn reply(&self, s: usize, (q, addr): (Message, SocketAddr), ttl: u32, marker: u8) {
        let mut answer = q.response_to(0);
        if marker != 0 {
            answer.answers.push(Record {
                name: q.questions[0].name.clone(),
                rtype: TYPE_HTTPS,
                class: 1,
                ttl,
                rdata: vec![0, 1, 0, 0, 5, 0, 1, marker],
            });
        }
        self.servers[s]
            .send_to(&answer.try_encode().unwrap(), addr)
            .await
            .unwrap();
    }

    async fn answer(&self, s: usize, ttl: u32, marker: u8) {
        self.reply(s, self.recv(s).await, ttl, marker).await
    }

    async fn get(&self, tag: &str, name: &str) -> Vec<u8> {
        let handler = self.engine.dns_router().ech_config_query_handler(tag);
        timeout(LIMIT, handler(name.into())).await.unwrap().unwrap()
    }

    async fn expect(&self, tag: &str, s: usize, ttl: u32, marker: u8) {
        let (got, ()) = tokio::join!(self.get(tag, NAME), self.answer(s, ttl, marker));
        assert_eq!(got, [marker]);
    }

    fn resolver(&self) -> DomainResolver {
        self.engine.dns_router().domain_resolver_for("one").unwrap()
    }

    async fn direct(
        &self,
        r: Option<&DomainResolver>,
        inbound: &str,
    ) -> Result<Vec<u8>, common::CoreError> {
        timeout(
            LIMIT,
            self.engine
                .dns_router()
                .fetch_ech_config_list(NAME, r, inbound),
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn both_orders_reuse_only_their_own_entry_and_release_all() {
    for first in [0, 1] {
        let lab = Lab::new(false).await;
        for s in [first, 1 - first] {
            lab.expect(["one", "two"][s], s, 60, 1 + s as u8).await;
        }
        // Another configured outbound even though it uses the same resolver.
        lab.expect("three", 0, 60, 3).await;
        lab.engine.clear_dns_cache();
        for (tag, value) in [("one", 1), ("two", 2), ("three", 3)] {
            assert_eq!(lab.get(tag, "CaChe.TesT.").await, [value]);
        }
        let report = lab.engine.clear_memory_caches();
        assert_eq!(report.ech_cache_entries, 3);
        assert!(report.released_bytes_estimate > 0);
        assert_eq!(lab.engine.clear_memory_caches().ech_cache_entries, 0);
        lab.expect("one", 0, 60, 4).await;
        lab.expect("two", 1, 60, 5).await;
    }
}

#[tokio::test]
async fn zero_ttl_and_missing_param_are_not_retained() {
    let lab = Lab::new(false).await;
    for v in [1, 2] {
        lab.expect("one", 0, 0, v).await;
    }
    let r = lab.resolver();
    let (bad, ()) = tokio::join!(lab.direct(Some(&r), ""), lab.answer(0, 60, 0));
    assert!(bad.unwrap_err().to_string().contains("no ECH config found"));
    assert_eq!(lab.engine.clear_memory_caches().ech_cache_entries, 0);
    lab.expect("one", 0, 60, 3).await;
}

#[tokio::test]
async fn effective_resolver_precedes_hit_including_missing_and_unknown() {
    let lab = Lab::new(false).await;
    let mut r = lab.resolver();
    let (a, ()) = tokio::join!(lab.direct(Some(&r), ""), lab.answer(0, 60, 1));
    assert_eq!(a.unwrap(), [1]);
    assert!(lab
        .direct(None, "")
        .await
        .unwrap_err()
        .to_string()
        .contains("requires"));
    r.server = Some("missing".into());
    assert!(lab.direct(Some(&r), "").await.is_err());
    r.server = Some("b".into());
    let (b, ()) = tokio::join!(lab.direct(Some(&r), ""), lab.answer(1, 60, 2));
    assert_eq!(b.unwrap(), [2]);
}

#[tokio::test]
async fn default_and_equivalent_policy_share_but_each_changed_option_misses() {
    let lab = Lab::new(true).await;
    let (a, ()) = tokio::join!(lab.direct(None, ""), lab.answer(0, 60, 1));
    assert_eq!(a.unwrap(), [1]);
    let base = lab.resolver();
    assert_eq!(lab.direct(Some(&base), "").await.unwrap(), [1]);
    for i in 2..=8 {
        let mut r = base.clone();
        let mut inbound = "";
        match i {
            2 => r.rewrite_ttl = Some(17),
            3 => r.client_subnet = Some("192.0.2.7/24".into()),
            4 => r.timeout = Some("2s".into()),
            5 => r.disable_cache = true,
            6 => r.disable_optimistic_cache = true,
            7 => r.strategy = Some("ipv4_only".into()),
            _ => inbound = "in",
        }
        let (v, ()) = tokio::join!(lab.direct(Some(&r), inbound), lab.answer(0, 60, i));
        assert_eq!(v.unwrap(), [i]);
        if i == 3 {
            r.client_subnet = Some("192.0.2.0/24".into());
        }
        if i == 4 {
            r.timeout = Some("2000ms".into());
        }
        assert_eq!(lab.direct(Some(&r), inbound).await.unwrap(), [i]);
    }
    assert_eq!(lab.direct(None, "").await.unwrap(), [1]);
    assert_eq!(lab.engine.clear_memory_caches().ech_cache_entries, 8);
}

#[tokio::test]
async fn same_scope_slow_completion_cannot_overwrite_a_fresher_fill() {
    let lab = Lab::new(false).await;
    let handler = lab.engine.dns_router().ech_config_query_handler("one");
    let slow = tokio::spawn(handler(NAME.into()));
    let first = lab.recv(0).await;
    lab.expect("one", 0, 60, 2).await;
    lab.reply(0, first, 60, 1).await;
    assert_eq!(timeout(LIMIT, slow).await.unwrap().unwrap().unwrap(), [2]);
    assert_eq!(lab.get("one", NAME).await, [2]);
}

#[tokio::test]
async fn clear_during_a_miss_finishes_the_caller_without_refilling() {
    let lab = Lab::new(false).await;
    let handler = lab.engine.dns_router().ech_config_query_handler("one");
    let slow = tokio::spawn(handler(NAME.into()));
    let first = lab.recv(0).await;
    assert_eq!(lab.engine.clear_memory_caches().ech_cache_entries, 0);
    lab.reply(0, first, 60, 1).await;
    assert_eq!(timeout(LIMIT, slow).await.unwrap().unwrap().unwrap(), [1]);
    assert_eq!(lab.engine.clear_memory_caches().ech_cache_entries, 0);
    lab.expect("one", 0, 60, 2).await;
}

#[tokio::test]
async fn tls_config_clones_share_but_replacements_do_not_even_with_same_tag() {
    let lab = Lab::new(false).await;
    let config = || TlsOptions {
        enabled: true,
        ech: Some(EchOptions {
            enabled: true,
            query_server_name: NAME.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let run = |tls: TlsOptions| {
        let handler = lab.engine.dns_router().ech_config_query_handler("one");
        async move {
            // Intentionally truncated marker: parsing must still reject it.
            let err = tls::tls::with_ech_config_query(
                handler,
                Box::pin(tls::tls::resolve_ech_query(&tls, "inner.test")),
            )
            .await
            .unwrap_err();
            assert!(err
                .to_string()
                .contains("fetch ECH config list for cache.test"));
        }
    };
    let a = config();
    tokio::join!(run(a.clone()), lab.answer(0, 60, 1));
    timeout(LIMIT, run(a.clone())).await.unwrap();
    tokio::join!(run(config()), lab.answer(0, 60, 2));
    timeout(LIMIT, run(a)).await.unwrap();
    assert_eq!(lab.engine.clear_memory_caches().ech_cache_entries, 2);
}

#[tokio::test]
async fn separate_engines_and_distinct_names_are_independent() {
    let a = Lab::new(false).await;
    let b = Lab::new(false).await;
    a.expect("one", 0, 60, 1).await;
    b.expect("one", 0, 60, 2).await;
    let (other, ()) = tokio::join!(a.get("one", "other.test"), a.answer(0, 60, 3));
    assert_eq!(other, [3]);
    assert_eq!(a.get("one", NAME).await, [1]);
    assert_eq!(a.engine.clear_memory_caches().ech_cache_entries, 2);
    assert_eq!(b.get("one", NAME).await, [2]);
    assert_eq!(b.engine.clear_memory_caches().ech_cache_entries, 1);
}

#[tokio::test]
async fn parallel_resolvers_cannot_overwrite_one_another() {
    let lab = Lab::new(false).await;
    let a = lab.engine.dns_router().ech_config_query_handler("one");
    let b = lab.engine.dns_router().ech_config_query_handler("two");
    let first = tokio::spawn(a(NAME.into()));
    let second = tokio::spawn(b(NAME.into()));
    let (qa, qb) = tokio::join!(lab.recv(0), lab.recv(1));
    lab.reply(1, qb, 60, 2).await;
    assert_eq!(timeout(LIMIT, second).await.unwrap().unwrap().unwrap(), [2]);
    lab.reply(0, qa, 60, 1).await;
    assert_eq!(timeout(LIMIT, first).await.unwrap().unwrap().unwrap(), [1]);
    assert_eq!(lab.get("one", NAME).await, [1]);
    assert_eq!(lab.get("two", NAME).await, [2]);
}

#[tokio::test]
async fn dns_transport_scope_survives_cloning_and_is_separate_from_leaf() {
    let lab = Lab::new(false).await;
    let router = lab.engine.dns_router();
    let remote = || common::RemoteDns {
        server: "127.0.0.1".into(),
        server_port: Some(853),
        detour: None,
        domain_resolver: Some(lab.resolver()),
        tls: Some(TlsOptions {
            enabled: true,
            ech: Some(EchOptions {
                enabled: true,
                query_server_name: NAME.into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        dialer: Default::default(),
    };
    let one = remote();
    let two = remote();
    lab.expect("one", 0, 60, 1).await;
    for (r, marker) in [(&one, 2), (&two, 3)] {
        let handler = router.dns_ech_query_handler(r);
        let (value, ()) = tokio::join!(handler(NAME.into()), lab.answer(0, 60, marker));
        assert_eq!(value.unwrap(), [marker]);
    }
    let cloned = one.clone();
    let handler = router.dns_ech_query_handler(&cloned);
    assert_eq!(
        timeout(LIMIT, handler(NAME.into())).await.unwrap().unwrap(),
        [2]
    );
    assert_eq!(lab.engine.clear_memory_caches().ech_cache_entries, 3);
}
