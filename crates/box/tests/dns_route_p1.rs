//! DNS delivery and ordinary group routing through loopback-only peers.
use serde_json::{json, Value};
use singbox::dns::{Edns, Message, TYPE_A};
use singbox::{Engine, Target};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

const LOCAL: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(3);

fn engine(options: Value) -> Arc<Engine> {
    Engine::new(option::parse(&options.to_string()).unwrap())
}

async fn dns_inbound(dns: Value) -> (Arc<Engine>, SocketAddr, SocketAddr, SocketAddr) {
    let server = engine(json!({
        "inbounds": [
            {"type":"mixed","tag":"m","listen":"127.0.0.1","listen_port":0},
            {"type":"direct","tag":"u","listen":"127.0.0.1","listen_port":0,
             "network":["udp"],"override_address":"192.0.2.1","override_port":53},
            {"type":"direct","tag":"t","listen":"127.0.0.1","listen_port":0,
             "network":["tcp"],"override_address":"192.0.2.1","override_port":53}
        ],
        "outbounds":[{"type":"direct","tag":"local"}],
        "route":{"default_domain_resolver":"static","rules":[{"port":53,"action":"hijack-dns"}]},
        "dns":dns
    }));
    let addr = server.start_inbounds().await.unwrap();
    (server, addr["u"], addr["t"], addr["m"])
}

async fn udp(addr: SocketAddr, query: &Message, wait: Duration) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind(LOCAL).await.unwrap();
    sock.connect(addr).await.unwrap();
    sock.send(&query.encode()).await.unwrap();
    let mut buf = vec![0; 65535];
    let len = timeout(wait, sock.recv(&mut buf)).await.ok()?.unwrap();
    buf.truncate(len);
    Some(buf)
}

async fn socks_udp(addr: SocketAddr, query: &Message) -> Option<Vec<u8>> {
    let mut control = TcpStream::connect(addr).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(control.read_u16().await.unwrap(), 0x0500);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let sock = UdpSocket::bind(LOCAL).await.unwrap();
    sock.connect(("127.0.0.1", u16::from_be_bytes([reply[8], reply[9]])))
        .await
        .unwrap();
    let mut packet = vec![0, 0, 0, 1, 192, 0, 2, 1, 0, 53];
    packet.extend(query.encode());
    sock.send(&packet).await.unwrap();
    let mut buf = [0; 4096];
    let len = timeout(Duration::from_millis(750), sock.recv(&mut buf))
        .await
        .ok()?
        .unwrap();
    assert_eq!(&buf[..10], &packet[..10]);
    Some(buf[10..len].to_vec())
}

async fn tcp(addr: SocketAddr, query: &Message) -> Option<Vec<u8>> {
    timeout(WAIT, async {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        let wire = query.encode();
        conn.write_u16(wire.len() as u16).await.unwrap();
        conn.write_all(&wire).await.unwrap();
        let mut size = [0; 2];
        if conn.read(&mut size[..1]).await.unwrap() == 0 {
            return None;
        }
        conn.read_exact(&mut size[1..]).await.unwrap();
        let mut buf = vec![0; u16::from_be_bytes(size) as usize];
        conn.read_exact(&mut buf).await.unwrap();
        Some(buf)
    })
    .await
    .unwrap()
}

// A single 32-byte question section (including the header). The fixture never
// sends an oversized UDP response. TC on the upstream leg requires TCP retry.
fn answer(wire: &[u8], count: u16, tc: bool) -> Vec<u8> {
    let mut msg = Message::decode(wire).unwrap().response_to(0);
    msg.edns = None;
    let mut buf = msg.encode();
    assert_eq!(buf.len(), 32);
    if tc {
        buf[2] |= 2;
    } else {
        buf[6..8].copy_from_slice(&count.to_be_bytes());
        for i in 0..count {
            buf.extend_from_slice(&[
                192,
                12,
                0,
                1,
                0,
                1,
                0,
                0,
                0,
                60,
                0,
                4,
                192,
                0,
                2,
                i as u8 + 1,
            ]);
        }
    }
    buf
}

#[tokio::test]
async fn downstream_udp_budget_and_upstream_tcp_retry() {
    let mut results = Vec::new();
    for (count, size, retry) in [
        (16, 0, false),
        (17, 0, false),
        (30, 0, false),
        (31, 0, true),
        (52, 0, true),
        (52, 1232, false),
        (75, 1232, false),
        (76, 1232, true),
        (52, 4096, false),
        (31, 128, true),
    ] {
        let server = TcpListener::bind(LOCAL).await.unwrap();
        let addr = server.local_addr().unwrap();
        let sock = UdpSocket::bind(addr).await.unwrap();
        let upstream = tokio::spawn(async move {
            let mut buf = [0; 4096];
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            sock.send_to(&answer(&buf[..n], count, retry), peer)
                .await
                .unwrap();
            if retry {
                let (mut conn, _) = server.accept().await.unwrap();
                let n = conn.read_u16().await.unwrap() as usize;
                conn.read_exact(&mut buf[..n]).await.unwrap();
                let full = answer(&buf[..n], count, false);
                conn.write_u16(full.len() as u16).await.unwrap();
                conn.write_all(&full).await.unwrap();
            }
        });
        let (_engine, u, t, m) = dns_inbound(json!({
            "servers":[{"type":"udp","tag":"static","server":"127.0.0.1","server_port":addr.port()}],
            "final":"static"
        }))
        .await;
        let mut query = Message::query(123, "limit-lab.test", TYPE_A);
        if size != 0 {
            query.edns = Some(Edns {
                udp_size: size,
                ..Default::default()
            });
        }
        let wire = udp(u, &query, WAIT).await.unwrap();
        let response = Message::decode(&wire).unwrap();
        timeout(WAIT, upstream).await.unwrap().unwrap();
        let tc = response.flags & 0x0200 != 0;
        let got = response.answers.len();
        let budget = usize::from(size.max(512));
        let expected = usize::from(count).min((budget - 32) / 16);
        eprintln!("P1 size {count} {size} {} {got} {tc}", wire.len());
        assert_eq!(response.id, query.id);
        assert_eq!(response.questions[0].name, "limit-lab.test");
        assert_eq!(response.rcode(), 0);
        results.push(wire.len() <= budget && got == expected && tc == (got < count as usize));
        if count == 52 && size == 0 {
            // The cache must still contain the complete answer.
            let via_socks = socks_udp(m, &query).await.unwrap();
            let decoded = Message::decode(&via_socks).unwrap();
            eprintln!(
                "P1 socks {} {} {}",
                via_socks.len(),
                decoded.answers.len(),
                decoded.flags & 512 != 0
            );
            results.push(
                via_socks.len() <= 512 && decoded.flags & 512 != 0 && decoded.answers.len() == 30,
            );
            let stream = tcp(t, &query).await.unwrap();
            let full = Message::decode(&stream).unwrap();
            eprintln!("P1 tcp {} {}", stream.len(), full.answers.len());
            assert_eq!(full.flags & 0x0200, 0);
            assert_eq!(full.answers.len(), 52);
        }
    }
    assert!(results.into_iter().all(|ok| ok));
}

#[tokio::test]
async fn silent_drop_is_distinct_from_refusal_and_tcp_eof() {
    let (_engine, u, t, m) = dns_inbound(json!({
        "servers":[{"type":"hosts","tag":"static","predefined":{"safe.test":"192.0.2.5"}},
                       {"type":"fakeip","tag":"fake","inet4_range":"192.0.2.0/24"}],
        "rules":[
            {"domain":"other.test","action":"route","server":"fake"},
            {"domain":"drop.test","action":"reject","method":"drop"},
            {"domain":"refuse.test","action":"reject"}
        ],
        "final":"static"
    }))
    .await;
    let drop_query = Message::query(31, "drop.test", TYPE_A);
    let mut results = Vec::new();
    for (domain, kind) in [
        ("drop.test", TYPE_A),
        ("refuse.test", TYPE_A),
        ("other.test", 16),
        ("other.test", 65),
        ("other.test", 64),
    ] {
        let query = Message::query(30, domain, kind);
        let reply = udp(u, &query, Duration::from_millis(500)).await;
        results.push(reply.map(|v| Message::decode(&v).unwrap().rcode()));
    }
    let via_socks = socks_udp(m, &drop_query)
        .await
        .map(|wire| Message::decode(&wire).unwrap().rcode());
    let control = socks_udp(m, &Message::query(33, "refuse.test", TYPE_A))
        .await
        .unwrap();
    assert_eq!(Message::decode(&control).unwrap().rcode(), 5);
    eprintln!("P1 socks-policy {via_socks:?}");
    let eof = tcp(t, &drop_query).await.is_none();
    let refused = tcp(t, &Message::query(32, "refuse.test", TYPE_A))
        .await
        .unwrap();
    let code = Message::decode(&refused).unwrap().rcode();
    eprintln!("P1 responses {results:?} {eof} {code}");
    assert!(eof);
    assert!(via_socks.is_none());
    assert_eq!(code, 5);
    assert_eq!(results, [None, Some(5), None, Some(0), Some(0)]);
}

// The peers terminate SOCKS locally. Probe requests get 204, while business
// traffic gets a one-byte member marker after sending one byte of its own.
async fn member(id: u8, gate: Option<Arc<tokio::sync::Semaphore>>) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let probes = Arc::new(AtomicUsize::new(0));
    let counter = probes.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let counter = counter.clone();
            let gate = gate.clone();
            tokio::spawn(async move {
                let mut buf = [0; 256];
                assert_eq!(conn.read_u8().await.unwrap(), 5);
                let methods = conn.read_u8().await.unwrap() as usize;
                conn.read_exact(&mut buf[..methods]).await.unwrap();
                conn.write_all(&[5, 0]).await.unwrap();
                conn.read_exact(&mut buf[..4]).await.unwrap();
                assert_eq!(&buf[..3], &[5, 1, 0]);
                let n = match buf[3] {
                    1 => 4,
                    3 => conn.read_u8().await.unwrap() as usize,
                    4 => 16,
                    _ => unreachable!(),
                };
                conn.read_exact(&mut buf[..n]).await.unwrap();
                let port = conn.read_u16().await.unwrap();
                conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                if port == 8080 {
                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") && headers.len() < 4096 {
                        headers.push(conn.read_u8().await.unwrap());
                    }
                    assert!(headers.starts_with(b"HEAD "));
                    counter.fetch_add(1, Ordering::SeqCst);
                    if let Some(g) = gate {
                        g.acquire().await.unwrap().forget();
                    }
                    conn.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    assert_eq!(conn.read_u8().await.unwrap(), 42);
                    conn.write_u8(id).await.unwrap();
                }
            });
        }
    });
    (port, probes)
}

async fn pool(
    strategy: &str,
    interval: &str,
    rule: bool,
    gate: Option<Arc<tokio::sync::Semaphore>>,
) -> (Arc<Engine>, [Arc<AtomicUsize>; 2]) {
    let (x, a) = member(b'X', gate.clone()).await;
    let (y, b) = member(b'Y', gate).await;
    let route = if rule {
        json!({"rules":[{"port":8443,"action":"route","outbound":"pool"}],"final":"X"})
    } else {
        json!({"final":"pool"})
    };
    let e = engine(json!({
        "outbounds":[
            {"type":"loadbalance","tag":"pool","outbounds":["X","Y"],"strategy":strategy,
             "url":"http://127.0.0.1:8080/check","interval":interval},
            {"type":"socks","tag":"X","server":"127.0.0.1","server_port":x},
            {"type":"socks","tag":"Y","server":"127.0.0.1","server_port":y}
        ],
        "route":route
    }));
    (e, [a, b])
}

fn target(index: usize, source: u8) -> Target {
    Target {
        host: format!("host{index}.test"),
        port: 8443,
        network: "tcp".into(),
        inbound: "unit".into(),
        meta: singbox::TargetMeta {
            source_ip: Some([192, 0, 2, source].into()),
            source_port: Some(50000),
            ..Default::default()
        },
    }
}

async fn exchange(e: &Arc<Engine>, dst: &Target) -> char {
    timeout(WAIT, async {
        let mut stream = e.dial(dst).await.unwrap();
        stream.write_u8(42).await.unwrap();
        char::from(stream.read_u8().await.unwrap())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn loadbalance_ordinary_dials_drive_periodic_checks() {
    let mut ok = true;
    for strategy in ["consistent-hashing", "sticky-sessions"] {
        let (e, probes) = pool(strategy, "1s", false, None).await;
        let dst = target(0, 1);
        let first = exchange(&e, &dst).await;
        sleep(Duration::from_millis(1500)).await;
        let mut sequence = String::new();
        for _ in 0..8 {
            sequence.push(exchange(&e, &dst).await);
        }
        // A burst of touches must keep the same timer, not create one per dial.
        timeout(WAIT, async {
            while probes.iter().any(|p| p.load(Ordering::SeqCst) < 2) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .ok();
        let counts = probes.each_ref().map(|p| p.load(Ordering::SeqCst));
        eprintln!("P1 auto {strategy} {first} {sequence} {counts:?}");
        ok &= sequence
            .chars()
            .all(|c| c == sequence.as_bytes()[0] as char)
            && counts.iter().all(|n| (2..=3).contains(n))
            && e.loadbalance_latencies("pool").len() == 2;
    }
    assert!(ok);
}

fn keyed(e: &Engine, dst: &Target) -> String {
    let key = (dst.meta.source_ip.unwrap().to_string(), dst.host.clone());
    e.group_manager()
        .resolve_group_network_key("pool", 0, &dst.network, Some(&key))
        .unwrap()
}

#[tokio::test]
async fn healthy_routes_use_the_flow_key_without_advancing_round_robin_twice() {
    let mut ok = true;
    for strategy in ["consistent-hashing", "sticky-sessions", "round-robin"] {
        for rule in [false, true] {
            let (e, probes) = pool(strategy, "5m", rule, None).await;
            assert_eq!(e.loadbalance_check("pool").await.unwrap().len(), 2);
            let mut sequence = String::new();
            for i in 0..32 {
                sequence.push(exchange(&e, &target(i, 1)).await);
            }
            let expected: String = (0..32).map(|i| keyed(&e, &target(i, 1))).collect();
            eprintln!("P1 keys {strategy} {rule} {sequence} {expected}");
            ok &= sequence == expected && sequence.contains('X') && sequence.contains('Y');
            if strategy == "round-robin" {
                ok &= sequence == "XY".repeat(16);
            } else {
                for i in 1..=32 {
                    let mut dst = target(1, i);
                    dst.meta.source_port = Some(40000 + u16::from(i));
                    let actual = exchange(&e, &dst).await;
                    ok &= actual.to_string() == keyed(&e, &dst);
                    dst.network = "udp".into();
                    let adapter::RouteDecision::Outbound(leaf) = e.route_decision(&dst).unwrap()
                    else {
                        panic!()
                    };
                    ok &= leaf == keyed(&e, &dst);
                }
            }
            assert!(probes.iter().all(|p| p.load(Ordering::SeqCst) == 1));
        }
    }
    assert!(ok);
}

#[tokio::test]
async fn active_manual_check_is_not_duplicated_by_dials() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let (e, probes) = pool("consistent-hashing", "1s", false, Some(gate.clone())).await;
    let manual = e.clone();
    let check = tokio::spawn(async move { manual.loadbalance_check("pool").await.unwrap() });
    timeout(WAIT, async {
        while probes.iter().any(|p| p.load(Ordering::SeqCst) == 0) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for _ in 0..8 {
        exchange(&e, &target(1, 1)).await;
    }
    sleep(Duration::from_millis(1300)).await;
    let counts = probes.each_ref().map(|p| p.load(Ordering::SeqCst));
    gate.add_permits(2);
    assert_eq!(timeout(WAIT, check).await.unwrap().unwrap().len(), 2);
    eprintln!("P1 overlap {counts:?}");
    assert_eq!(counts, [1, 1]);
}
