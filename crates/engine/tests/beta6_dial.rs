//! Loopback-only beta.6 regressions. No live resolvers or remote peers.
use common::Target;
use engine::Engine;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

fn engine(config: Value) -> Arc<Engine> {
    Engine::new(option::parse(&config.to_string()).unwrap())
}

fn target() -> Target {
    Target {
        host: "end.test".into(),
        port: 81,
        network: "tcp".into(),
        inbound: "in".into(),
        meta: Default::default(),
    }
}

fn proxy(port: u16) -> Value {
    json!({"type":"http","tag":"p","server":"127.0.0.1","server_port":port})
}

#[tokio::test]
async fn routed_proxy_tries_resolved_ips_in_order_without_mutating_the_target() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let engine = engine(
        json!({"outbounds":[proxy(peer.local_addr().unwrap().port())],"route":{"final":"p"}}),
    );
    let mut dst = target();
    dst.meta.destination_ips = vec!["127.0.0.2".parse().unwrap(), "127.0.0.1".parse().unwrap()];
    let service = async {
        for (host, code) in [("127.0.0.2", 502), ("127.0.0.1", 200)] {
            let mut stream = BufReader::new(peer.accept().await.unwrap().0);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(
                line.split_whitespace().nth(1),
                Some(format!("{host}:81").as_str())
            );
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            stream
                .get_mut()
                .write_all(format!("HTTP/1.1 {code} reply\r\n\r\n").as_bytes())
                .await
                .unwrap();
        }
    };
    timeout(Duration::from_secs(4), async {
        let (result, ()) = tokio::join!(engine.dial(&dst), service);
        result.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(dst.host, "end.test");
    assert_eq!(dst.meta.destination_ips.len(), 2);
}

#[tokio::test]
async fn resolver_deadline_precedes_direct_and_proxy_connect() {
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for mode in ["direct", "proxy", "default"] {
        let mut out = if mode == "direct" {
            json!({"type":"direct","tag":"p"})
        } else {
            proxy(peer.local_addr().unwrap().port())
        };
        if mode != "direct" {
            out["server"] = json!("hop.test");
        }
        let resolver = json!({"server":"lab","timeout":"50ms","strategy":"ipv4_only"});
        let mut route = json!({"final":"p"});
        if mode == "default" {
            route["default_domain_resolver"] = resolver;
        } else {
            out["domain_resolver"] = resolver;
        }
        let engine = engine(json!({"outbounds":[out],"route":route,
            "dns":{"servers":[{"type":"udp","tag":"lab","server":"127.0.0.1","server_port":dns.local_addr().unwrap().port()}]}}));
        let dst = target();
        let mut buf = [0; 512];
        timeout(Duration::from_secs(2), async {
            let (result, query) = tokio::join!(engine.dial(&dst), dns.recv_from(&mut buf));
            assert!(query.is_ok());
            assert!(result.is_err(), "{mode}");
        })
        .await
        .unwrap();
    }
    assert!(timeout(Duration::from_millis(60), peer.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn negative_connect_budget_never_contacts_peer() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut out = proxy(peer.local_addr().unwrap().port());
    out["connect_timeout"] = json!("-1ms");
    let engine = engine(json!({"outbounds":[out],"route":{"final":"p"}}));
    let dst = target();
    assert!(timeout(Duration::from_secs(1), engine.dial(&dst))
        .await
        .unwrap()
        .is_err());
    assert!(timeout(Duration::from_millis(60), peer.accept())
        .await
        .is_err());
}

#[test]
fn signed_delays_do_not_become_defaults() {
    let config = json!({"outbounds":[{"type":"direct","tag":"d","connect_timeout":"0s","fallback_delay":"-2ms"}]});
    let opts = option::parse(&config.to_string()).unwrap();
    assert!(opts.outbounds[0].dialer.fallback_immediate);
    assert!(!opts.outbounds[0].dialer.connect_timeout_expired);
    assert!(opts.outbounds[0].dialer.connect_timeout.is_none());
}

#[test]
fn empty_outbound_object_and_explicit_empty_tag_differ() {
    let mut out = proxy(1);
    out["detour"] = json!({});
    let opts = option::parse(&json!({"outbounds":[out]}).to_string()).unwrap();
    assert!(opts.outbounds[0].kind.detour().is_none());
    for value in [json!({"tag":""}), json!({"unknown":true})] {
        out["detour"] = value;
        assert!(option::parse(&json!({"outbounds":[out]}).to_string()).is_err());
    }
}
