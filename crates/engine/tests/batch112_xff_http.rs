//! An HTTP CONNECT reply precedes routing. Only a round trip through the
//! source-restricted route proves that the engine used the expected peer.
use engine::Engine;
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn batch112_xff_checks_explicit_trust_at_both_config_entry_points() {
    for policy in [
        json!({"enabled":true}),
        json!({"enabled":true,"trusted_proxies":[]}),
        json!({"enabled":true,"trusted_proxies":["127.0.0.1",42]}),
        json!({"enabled":true,"trusted_proxies":["192.0.2.1/33"]}),
        json!({"enabled":true,"trusted_proxies":["2001:db8::1/129"]}),
        json!({"enabled":true,"trusted_proxies":["127.0.0.1"],"trust_all":true}),
        json!({"enabled":"yes","trusted_proxies":"127.0.0.1"}),
    ] {
        let cfg = json!({"experimental":{"x_forwarded_for":policy}}).to_string();
        assert!(option::check_fragment(&cfg).is_err(), "{cfg}");
        assert!(option::parse(&cfg).is_err(), "{cfg}");
    }
}

#[tokio::test]
async fn batch112_xff_json_http_source_route() {
    let strict =
        json!({"x_forwarded_for":{"enabled":true,"trusted_proxies":["127.0.0.1","10.0.0.0/8"]}});
    let chain = "X-Forwarded-For: 192.0.2.99, 203.0.113.7\r\nx-forwarded-for: 10.0.0.1";
    for (experimental, headers, expected_ip, port) in [
        (json!({}), "X-Forwarded-For: invalid, 192.0.2.1:90\r\nx-forwarded-for: ::ffff:192.0.2.4, 198.51.100.3", "192.0.2.4", 4123),
        (json!({}), "X-Forwarded-For: unknown, 192.0.2.1:90", "127.0.0.1", 4123),
        (strict.clone(), chain, "203.0.113.7", 4123),
        (strict.clone(), "X-Forwarded-For: 203.0.113.7:8080, 10.0.0.1", "203.0.113.7", 8080),
        (strict, "X-Forwarded-For: 203.0.113.7, bad", "127.0.0.1", 4123),
        (json!({"x_forwarded_for":{"enabled":true,"trusted_proxies":"10.0.0.0/8"}}), chain, "127.0.0.1", 4123),
    ] {
        let cfg = json!({
            "experimental":experimental,
            "outbounds":[{"type":"block","tag":"deny"},{"type":"direct","tag":"ok"}],
            "route":{"rules":[{"source_ip_cidr":[format!("{expected_ip}/32")],"source_port":port,"outbound":"ok"}],"final":"deny"}
        }).to_string();
        option::check_fragment(&cfg).unwrap();
        let engine = Engine::new(option::parse(&cfg).unwrap());
        assert_eq!(engine.construction_error(), None);
        let dst = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = dst.local_addr().unwrap();
        let (mut client, inbound) = tokio::io::duplex(2048);
        let handler = proto::inbound::mixed::handle_http_inbound(
            engine.clone(), Box::pin(inbound), "http", &[], "127.0.0.1:4123".parse().unwrap(), None,
        );
        let exchange = async {
            client.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n{headers}\r\n\r\nping").as_bytes()).await.unwrap();
            let (mut target, _) = dst.accept().await.unwrap();
            let mut b = [0; 4];
            target.read_exact(&mut b).await.unwrap();
            assert_eq!(&b,b"ping");
            target.write_all(b"pong").await.unwrap();
            target.shutdown().await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply,b"HTTP/1.1 200 Connection established\r\n\r\npong");
            Ok::<_,common::CoreError>(())
        };
        tokio::time::timeout(Duration::from_secs(4),async { tokio::try_join!(handler,exchange) })
            .await.expect("source route stalled").unwrap_or_else(|err| panic!("{headers}, expected {expected_ip}:{port}: {err}"));
        engine.close_tasks();
    }
}

#[tokio::test]
async fn batch112_xff_reverse_proxy_wire_headers() {
    use proto::inbound::masquerade_proxy::{proxy, ProxyRequest};
    let trusted = json!({"x_forwarded_for":{"enabled":true,"trusted_proxies":"10.0.0.0/8"}});
    for (experimental, peer, last, expected) in [
        (json!({}), "10.0.0.2:443", "10.0.0.1", None),
        (trusted.clone(), "198.51.100.1:443", "10.0.0.1", None),
        (trusted.clone(), "10.0.0.2:443", "bad", None),
        (
            trusted,
            "10.0.0.2:443",
            "10.0.0.1",
            Some("203.0.113.7, 10.0.0.1, 10.0.0.2"),
        ),
    ] {
        let cfg = json!({"experimental":experimental}).to_string();
        let policy = option::parse(&cfg).unwrap().experimental.x_forwarded_for;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = common::Masquerade {
            kind: "proxy".into(),
            url: format!("http://{}", listener.local_addr().unwrap()),
            ..Default::default()
        };
        let first = "192.0.2.99, 203.0.113.7:8080";
        let request = ProxyRequest {
            method: "GET".into(),
            path: "/check".into(),
            authority: None,
            headers: vec![
                ("X-Forwarded-For".into(), first.into()),
                ("x-FORWARDED-for".into(), last.into()),
                ("Forwarded".into(), "for=192.0.2.99".into()),
                ("x-Forwarded-Host".into(), "client.invalid".into()),
                ("X-FORWARDED-PROTO".into(), "https".into()),
                ("x-keep".into(), "preserved".into()),
            ],
            forwarded_for: policy.rebuilt(peer.parse().unwrap(), &[first, last]),
            body: Vec::new(),
        };
        let inspect = async {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(conn.read_u8().await.unwrap());
                assert!(head.len() < 8192);
            }
            let text = String::from_utf8(head).unwrap().to_ascii_lowercase();
            let forwarded: Vec<_> = text
                .lines()
                .filter(|s| s.starts_with("forwarded:") || s.starts_with("x-forwarded-"))
                .collect();
            assert_eq!(
                forwarded,
                expected
                    .map(|v| format!("x-forwarded-for: {v}"))
                    .into_iter()
                    .collect::<Vec<_>>()
            );
            assert!(text.contains("\r\nx-keep: preserved\r\n"));
            conn.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        };
        let (response, ()) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(proxy(&target, request), inspect)
        })
        .await
        .unwrap();
        assert_eq!(response.status, 204);
    }
}
