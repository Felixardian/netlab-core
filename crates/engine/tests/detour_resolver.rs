//! TCP proxy server lookup only. All possible connections terminate on loopback.
use common::{BoxStream, CoreError, Target};
use dns::{Message, Record, TYPE_A, TYPE_AAAA};
use engine::Engine;
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(3);
const NAME: &str = "mid.test";

struct Lab {
    resolver: UdpSocket,
    default_dns: UdpSocket,
    via: TcpListener,
    direct: TcpListener,
}

impl Lab {
    async fn new() -> Self {
        Self {
            resolver: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            default_dns: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            via: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            direct: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        }
    }

    fn port(&self) -> u16 {
        self.direct.local_addr().unwrap().port()
    }

    fn config(&self, server: &str, resolver: Value) -> String {
        json!({
            "dns":{"servers":[
                {"type":"udp","tag":"other","server":"127.0.0.1","server_port":self.default_dns.local_addr().unwrap().port()},
                {"type":"udp","tag":"specified","server":"127.0.0.1","server_port":self.resolver.local_addr().unwrap().port()}
            ],"timeout":"2s","strategy":"ipv4_only"},
            "route":{"default_domain_resolver":"other"},
            "outbounds":[
                {"type":"http","tag":"app","version":1,"server":server,"server_port":self.port(),
                 "detour":{"tag":"group"},"domain_resolver":resolver},
                {"type":"selector","tag":"group","outbounds":["via"]},
                {"type":"http","tag":"via","version":1,"server":"127.0.0.1","server_port":self.via.local_addr().unwrap().port()}
            ]
        }).to_string()
    }

    fn engine(&self, server: &str, resolver: Value) -> Arc<Engine> {
        Engine::new(option::parse(&self.config(server, resolver)).unwrap())
    }

    async fn query(&self) -> (Message, SocketAddr) {
        let mut buf = [0; 2048];
        let (n, peer) = self.resolver.recv_from(&mut buf).await.unwrap();
        let query = Message::decode(&buf[..n]).unwrap();
        assert_eq!(query.questions.len(), 1);
        assert_eq!(query.questions[0].name.trim_end_matches('.'), NAME);
        (query, peer)
    }

    async fn answer(&self, rcode: u16, records: Vec<Record>) {
        let (q, peer) = self.query().await;
        assert_eq!(q.questions[0].qtype, TYPE_A);
        let mut response = q.response_to(rcode);
        response.answers = records;
        self.resolver
            .send_to(&response.encode(), peer)
            .await
            .unwrap();
    }

    async fn no_bypass(&self) {
        let mut buf = [0; 32];
        let mut explicit = [0; 32];
        assert!(timeout(Duration::from_millis(40), async {
            tokio::select! {
                _ = self.via.accept()=>panic!("extra detour attempt"),
                _ = self.direct.accept()=>panic!("bypassed detour"),
                _ = self.default_dns.recv_from(&mut buf)=>panic!("queried default resolver"),
                _ = self.resolver.recv_from(&mut explicit)=>panic!("extra explicit lookup"),
            }
        })
        .await
        .is_err());
    }

    async fn hop(&self, host: &str, success: bool) {
        let (stream, _) = self.via.accept().await.unwrap();
        let mut s = BufReader::new(stream);
        connect(&mut s, &format!("{host}:{}", self.port()), success).await;
        if success {
            // Emulate the upstream proxy through the accepted tunnel.
            connect(&mut s, "sink.test:8080", true).await;
        }
    }
}

async fn connect(s: &mut BufReader<TcpStream>, authority: &str, success: bool) {
    let mut line = String::new();
    s.read_line(&mut line).await.unwrap();
    assert_eq!(line, format!("CONNECT {authority} HTTP/1.1\r\n"));
    loop {
        line.clear();
        assert_ne!(s.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    let reply = if success {
        "HTTP/1.1 200 OK\r\n\r\n"
    } else {
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
    };
    s.write_all(reply.as_bytes()).await.unwrap();
}

async fn dial(engine: Arc<Engine>) -> Result<BoxStream, CoreError> {
    engine
        .dial_via(
            "app",
            &Target {
                host: "sink.test".into(),
                port: 8080,
                network: "tcp".into(),
                inbound: "test".into(),
                meta: Default::default(),
            },
        )
        .await
}

#[tokio::test]
async fn ordered_dual_stack_retry_keeps_final_name() {
    let l = Lab::new().await;
    let engine = l.engine(NAME, json!({"server":"specified","strategy":"prefer_ipv6"}));
    let peer = async {
        let mut families = Vec::new();
        for _ in 0..2 {
            let (q, addr) = l.query().await;
            let family = q.questions[0].qtype;
            families.push(family);
            let mut a = q.response_to(0);
            a.answers.push(match family {
                TYPE_A => Record::a(NAME, 30, "127.0.0.1".parse().unwrap()),
                TYPE_AAAA => Record::aaaa(NAME, 30, "::1".parse().unwrap()),
                _ => panic!("unexpected family"),
            });
            l.resolver.send_to(&a.encode(), addr).await.unwrap();
        }
        families.sort();
        assert_eq!(families, [TYPE_A, TYPE_AAAA]);
        l.hop("[::1]", false).await;
        l.hop("127.0.0.1", true).await;
    };
    let (result, ()) = timeout(LIMIT, async { tokio::join!(dial(engine), peer) })
        .await
        .unwrap();
    drop(result.unwrap());
    l.no_bypass().await;
}

#[tokio::test]
async fn all_candidates_rejected_keep_errors() {
    let l = Lab::new().await;
    let peer = async {
        l.answer(
            0,
            vec![
                Record::a(NAME, 30, "127.0.0.2".parse().unwrap()),
                Record::a(NAME, 30, "127.0.0.1".parse().unwrap()),
            ],
        )
        .await;
        l.hop("127.0.0.2", false).await;
        l.hop("127.0.0.1", false).await;
    };
    let (result, ()) = timeout(LIMIT, async {
        tokio::join!(dial(l.engine(NAME, json!("specified"))), peer)
    })
    .await
    .unwrap();
    let err = result.err().expect("all failed").to_string();
    assert!(
        err.contains("detour via")
            && err.contains(NAME)
            && err.contains("127.0.0.2")
            && err.contains("127.0.0.1"),
        "{err}"
    );
    assert_eq!(err.matches("unexpected status: 403").count(), 2);
    l.no_bypass().await;
}

#[tokio::test]
async fn nxdomain_and_empty_do_not_dial() {
    for (rcode, reason) in [(3, "rcode 3"), (0, "empty answer")] {
        let l = Lab::new().await;
        let (result, ()) = timeout(LIMIT, async {
            tokio::join!(
                dial(l.engine(NAME, json!("specified"))),
                l.answer(rcode, vec![])
            )
        })
        .await
        .unwrap();
        let error = result.err().expect("resolution must fail").to_string();
        assert!(error.contains(NAME) && error.contains(reason), "{error}");
        l.no_bypass().await;
    }
}

#[tokio::test]
async fn explicit_timeout_is_terminal() {
    let l = Lab::new().await;
    let engine = l.engine(NAME, json!({"server":"specified","timeout":"100ms"}));
    let (result, _) = timeout(Duration::from_secs(1), async {
        tokio::join!(dial(engine), l.query())
    })
    .await
    .unwrap();
    let error = result.err().expect("silent resolver must fail").to_string();
    assert!(error.contains(NAME) && error.contains("timeout"), "{error}");
    l.no_bypass().await;
}

#[tokio::test]
async fn cancelled_lookup_drops_late_answer() {
    let l = Lab::new().await;
    let engine = l.engine(NAME, json!("specified"));
    let mut pending = Box::pin(dial(engine.clone()));
    let (q, addr) = tokio::select! {
        _=&mut pending=>panic!("dial finished before the DNS reply"),
        q=timeout(LIMIT,l.query())=>q.unwrap(),
    };
    drop(pending);
    let mut a = q.response_to(0);
    a.answers
        .push(Record::a(NAME, 30, "127.0.0.1".parse().unwrap()));
    l.resolver.send_to(&a.encode(), addr).await.unwrap();
    l.no_bypass().await;
    let peer = async {
        l.answer(0, a.answers).await;
        l.hop("127.0.0.1", true).await;
    };
    let (result, ()) = timeout(LIMIT, async { tokio::join!(dial(engine), peer) })
        .await
        .unwrap();
    drop(result.unwrap());
    l.no_bypass().await;
}

#[tokio::test]
async fn ip_and_implicit_resolver_skip_lookup() {
    let l = Lab::new().await;
    assert!(option::parse(&l.config(NAME, json!("missing"))).is_err());
    for (name, resolver) in [
        (NAME, Value::Null),
        (NAME, json!("")),
        ("127.0.0.1", json!("missing")),
    ] {
        let (result, ()) = timeout(LIMIT, async {
            tokio::join!(dial(l.engine(name, resolver)), l.hop(name, true))
        })
        .await
        .unwrap();
        drop(result.unwrap());
        l.no_bypass().await;
    }
}

#[tokio::test]
async fn expired_explicit_lookup_never_acquires_the_default_budget() {
    let l = Lab::new().await;
    let engine = l.engine(NAME, json!({"server":"specified","timeout":"-1s"}));
    let err = timeout(LIMIT, dial(engine))
        .await
        .unwrap()
        .err()
        .expect("negative timeout must fail");
    assert!(err.to_string().contains("timeout"), "{err}");
    l.no_bypass().await;
}

#[tokio::test]
async fn legacy_strategy_with_default_does_not_force_detour_resolution() {
    let l = Lab::new().await;
    let mut config: Value = serde_json::from_str(&l.config(NAME, Value::Null)).unwrap();
    config["outbounds"][0]["domain_strategy"] = json!("prefer_ipv6");
    let engine = Engine::new(option::parse(&config.to_string()).unwrap());
    let (result, ()) = timeout(LIMIT, async {
        tokio::join!(dial(engine), l.hop(NAME, true))
    })
    .await
    .unwrap();
    drop(result.unwrap());
    l.no_bypass().await;
}

#[tokio::test]
async fn batch98_resolver_on_detour_keeps_selected_hop_and_never_dials_direct() {
    let l = Lab::new().await;
    let e = l.engine(NAME, json!("specified"));
    let resolver = batch98_resolver();
    let target = Target {
        host: NAME.into(),
        port: l.port(),
        network: "tcp".into(),
        inbound: "test".into(),
        meta: Default::default(),
    };
    let serve = async {
        l.answer(0, vec![Record::a(NAME, 30, "127.0.0.1".parse().unwrap())])
            .await;
        let (stream, _) = l.via.accept().await.unwrap();
        connect(
            &mut BufReader::new(stream),
            &format!("127.0.0.1:{}", l.port()),
            true,
        )
        .await;
    };
    let (result, ()) = timeout(LIMIT, async {
        tokio::join!(
            adapter::DialContext::dial_resolved_server(
                &*e,
                Some("group"),
                Some(&resolver),
                &target
            ),
            serve
        )
    })
    .await
    .unwrap();
    drop(result.unwrap());
    assert_eq!(target.host, NAME);
    l.no_bypass().await;
}

#[tokio::test]
async fn batch98_resolver_on_detour_terminal_failure_cannot_bypass() {
    let l = Lab::new().await;
    let e = l.engine(NAME, json!("specified"));
    let target = Target {
        host: NAME.into(),
        port: l.port(),
        network: "tcp".into(),
        inbound: "test".into(),
        meta: Default::default(),
    };
    let resolver = batch98_resolver();
    let (result, ()) = timeout(LIMIT, async {
        tokio::join!(
            adapter::DialContext::dial_resolved_server(
                &*e,
                Some("group"),
                Some(&resolver),
                &target
            ),
            l.answer(3, vec![])
        )
    })
    .await
    .unwrap();
    assert!(result.is_err());
    l.no_bypass().await;
}

fn batch98_resolver() -> common::DomainResolver {
    common::DomainResolver {
        explicit_server: true,
        server: Some("specified".into()),
        strategy: Some("ipv4_only".into()),
        timeout: None,
        disable_cache: true,
        disable_optimistic_cache: true,
        rewrite_ttl: None,
        client_subnet: None,
    }
}
