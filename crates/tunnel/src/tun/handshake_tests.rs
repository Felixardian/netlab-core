// Exercise the default stack through the same packet channel used by the host.
// Only the upstream is a real socket. No TUN device, DNS or remote peer.
use super::*;
use adapter::{BoxFuture, NatBehavior, PacketConn, ReplySink};
use common::{BoxStream, UdpAddr};
use netstack::tcp_engine::TcpState;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Loopback {
    delay: Option<Duration>,
    sniff: bool,
    hijack: bool,
    started: Notify,
    release: Notify,
    calls: AtomicU64,
    finished: std::sync::Mutex<Option<Instant>>,
}

impl DialContext for Loopback {
    fn judge_flow<'a>(
        &'a self,
        request: &'a FlowJudgeRequest,
    ) -> BoxFuture<'a, Result<FlowVerdict, CoreError>> {
        let mut v = FlowVerdict::accept();
        if self.sniff || self.hijack {
            v.target = Some(Target {
                host: request.destination.ip().to_string(),
                port: request.destination.port(),
                network: "tcp".into(),
                inbound: request.inbound.clone(),
                meta: common::TargetMeta {
                    pre_match: true,
                    ..Default::default()
                },
            });
            v.hijack_dns = self.hijack;
        } else {
            v.leaf = Some("direct".into());
        }
        Box::pin(async { Ok(v) })
    }

    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move {
            assert_eq!(target.host, "127.0.0.1");
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.started.notify_one();
            match self.delay {
                None => self.release.notified().await,
                Some(d) if !d.is_zero() => tokio::time::sleep(d).await,
                _ => {}
            }
            let result = TcpStream::connect((Ipv4Addr::LOCALHOST, target.port)).await;
            if let Err(err) = &result {
                assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
            }
            *self.finished.lock().unwrap() = Some(Instant::now());
            let stream: BoxStream = Box::pin(result.map_err(|_| msg("loopback dial failed"))?);
            Ok(stream)
        })
    }

    fn route(&self, _: &Target) -> Result<RouteDecision, CoreError> {
        Ok(RouteDecision::Outbound("direct".into()))
    }
    fn resolve_domain<'a>(
        &'a self,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<&'a str>,
        _: &'a str,
        _: bool,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, CoreError>> {
        unreachable!()
    }
    fn resolve_group_network(&self, _: &str, _: usize, _: &str) -> Result<String, CoreError> {
        unreachable!()
    }
    fn listen_packet_leaf<'a>(
        &'a self,
        _: &'a str,
        _: &'a UdpAddr,
        _: &'a str,
        _: usize,
    ) -> BoxFuture<'a, Result<PacketConn, CoreError>> {
        unreachable!()
    }
    fn udp_forward<'a>(
        &'a self,
        _: &'a str,
        _: (IpAddr, u16),
        _: &'a UdpAddr,
        _: &'a [u8],
        _: Duration,
        _: NatBehavior,
        _: NatBehavior,
        _: u32,
        _: ReplySink,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        unreachable!()
    }
    fn dns_exchange_raw<'a>(
        &'a self,
        _: &'a [u8],
        _: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        unreachable!()
    }
    fn handle_hijack_dns<'a>(
        &'a self,
        mut stream: BoxStream,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        assert!(self.hijack);
        Box::pin(async move {
            let mut data = [0; 3];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"\0\x01x");
            self.started.notify_one();
            Ok(())
        })
    }
}

async fn start(ctx: &Arc<Loopback>) -> (TunHandle, PacketChannel) {
    let config = option::parse(r#"{"inbounds":[{"type":"tun","tag":"test"}],"outbounds":[{"type":"direct","tag":"direct"}]}"#).unwrap();
    let option::InboundKind::Tun(options) = &config.inbounds[0].kind else {
        unreachable!()
    };
    let (host, stack) = PacketChannel::pair();
    let tun = start_tun_stack(ctx.clone(), "test", *options.clone(), stack, false, &[])
        .await
        .unwrap();
    (tun, host)
}

fn connect(port: u16) -> (TcpEngine, ConnId, Vec<u8>) {
    let mut client = TcpEngine::new(Default::default());
    let id = client
        .connect(
            (Ipv4Addr::new(192, 0, 2, 2).into(), 41000),
            (Ipv4Addr::LOCALHOST.into(), port),
            0,
        )
        .unwrap();
    let syn = client.take_output().pop().unwrap();
    (client, id, syn)
}

async fn receive(host: &mut PacketChannel) -> Vec<u8> {
    timeout(LIMIT, host.rx.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn p2_f09_refused_dial_resets_original_syn() {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ctx = Arc::new(Loopback {
        delay: Some(Duration::ZERO),
        ..Default::default()
    });
    let (tun, mut host) = start(&ctx).await;
    let (mut client, id, syn) = connect(socket.local_addr().unwrap().port());
    drop(socket);
    let seq = u32::from_be_bytes(syn[24..28].try_into().unwrap());
    host.tx.send(syn).await.unwrap();
    let first = receive(&mut host).await;
    client.input(&first, 1);
    let second = if client.is_established(id) {
        for p in client.take_output() {
            host.tx.send(p).await.unwrap();
        }
        let reset = receive(&mut host).await;
        Some(reset[33] & 0x16)
    } else {
        None
    };
    assert!(ctx.finished.lock().unwrap().is_some());
    assert_eq!(
        (first[33] & 0x16, second),
        (0x14, None),
        "only RST+ACK, no SYN-ACK"
    );
    assert_eq!(
        u32::from_be_bytes(first[28..32].try_into().unwrap()),
        seq.wrapping_add(1)
    );
    assert!(client.is_reset(id));
    assert_eq!(ctx.calls.load(Ordering::Relaxed), 1);
    tun.shutdown().await;
}

#[tokio::test]
async fn p2_f09_pending_dial_suppresses_duplicate_syn_then_relays() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ctx = Arc::new(Loopback::default());
    let (tun, mut host) = start(&ctx).await;
    let (mut client, id, syn) = connect(listener.local_addr().unwrap().port());
    host.tx.send(syn.clone()).await.unwrap();
    timeout(LIMIT, ctx.started.notified()).await.unwrap();
    host.tx.send(syn).await.unwrap();
    timeout(LIMIT, async {
        while tun.stats().packets_in < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(host.rx.is_empty(), "SYN-ACK while dial pending");
    ctx.release.notify_one();
    let reply = receive(&mut host).await;
    assert!(ctx.finished.lock().unwrap().is_some());
    client.input(&reply, 1);
    assert_eq!(client.state(id), Some(TcpState::Established));
    assert_eq!(client.write(id, b"ping", 2), 4);
    for p in client.take_output() {
        host.tx.send(p).await.unwrap();
    }
    let (mut peer, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
    let mut data = [0; 4];
    timeout(LIMIT, peer.read_exact(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&data, b"ping");
    peer.write_all(b"pong").await.unwrap();
    timeout(LIMIT, async {
        while client.read_ready_len(id) < 4 {
            client.input(&receive(&mut host).await, 3);
        }
    })
    .await
    .unwrap();
    assert_eq!(client.read(id, 4, 4), b"pong");
    assert_eq!(ctx.calls.load(Ordering::Relaxed), 1);
    tun.shutdown().await;
}

#[tokio::test]
async fn p2_f09_new_isn_cancels_pending_dial() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ctx = Arc::new(Loopback::default());
    let (tun, mut host) = start(&ctx).await;
    let port = listener.local_addr().unwrap().port();
    let (mut client, old, first) = connect(port);
    host.tx.send(first.clone()).await.unwrap();
    timeout(LIMIT, ctx.started.notified()).await.unwrap();
    client.forget(old);
    let id = client
        .connect(
            (Ipv4Addr::new(192, 0, 2, 2).into(), 41000),
            (Ipv4Addr::LOCALHOST.into(), port),
            1,
        )
        .unwrap();
    let second = client.take_output().pop().unwrap();
    assert_ne!(&first[24..28], &second[24..28]);
    host.tx.send(second).await.unwrap();
    timeout(LIMIT, ctx.started.notified()).await.unwrap();
    assert!(host.rx.is_empty());
    ctx.release.notify_one();
    client.input(&receive(&mut host).await, 2);
    assert!(client.is_established(id));
    assert_eq!(ctx.calls.load(Ordering::Relaxed), 2);
    tun.shutdown().await;
}

#[tokio::test]
async fn p2_f09_client_first_and_local_hijack_can_read() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    for hijack in [false, true] {
        let ctx = Arc::new(Loopback {
            sniff: !hijack,
            hijack,
            ..Default::default()
        });
        let (tun, mut host) = start(&ctx).await;
        let port = if hijack {
            53
        } else {
            listener.local_addr().unwrap().port()
        };
        let (mut client, id, syn) = connect(port);
        host.tx.send(syn).await.unwrap();
        client.input(&receive(&mut host).await, 1);
        assert!(client.is_established(id));
        assert_eq!(client.write(id, b"\0\x01x", 2), 3);
        for p in client.take_output() {
            host.tx.send(p).await.unwrap();
        }
        timeout(LIMIT, ctx.started.notified()).await.unwrap();
        assert_eq!(ctx.calls.load(Ordering::Relaxed), u64::from(!hijack));
        assert!(ctx.finished.lock().unwrap().is_none());
        if !hijack {
            // The pre-read bytes must survive until the upstream is ready.
            ctx.release.notify_one();
            let (mut peer, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let mut data = [0; 3];
            timeout(LIMIT, peer.read_exact(&mut data))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&data, b"\0\x01x");
        }
        tun.shutdown().await;
    }
}

#[test]
fn p2_f09_plain_and_bypass_fallback_still_wait_for_dial() {
    let mut v = FlowVerdict::accept();
    assert!(!client_first(&v));
    v.target = Some(Target {
        host: "192.0.2.1".into(),
        port: 443,
        network: "tcp".into(),
        inbound: "test".into(),
        meta: Default::default(),
    });
    assert!(!client_first(&v));
    v.target.as_mut().unwrap().meta.pre_match = true;
    v.bypass = true;
    assert!(!client_first(&v));
    v.bypass = false;
    v.leaf = Some("direct".into());
    v.dns_hijack_address = true;
    assert!(!client_first(&v));
}

#[tokio::test]
#[ignore = "manual loopback timing, no wall-clock assertions"]
async fn p2_f09_latency() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    for delay in [0, 25] {
        for i in 0..41 {
            let ctx = Arc::new(Loopback {
                delay: Some(Duration::from_millis(delay)),
                ..Default::default()
            });
            let (tun, mut host) = start(&ctx).await;
            let (mut client, id, syn) = connect(listener.local_addr().unwrap().port());
            let start_time = Instant::now();
            host.tx.send(syn).await.unwrap();
            let reply = receive(&mut host).await;
            let first = start_time.elapsed();
            client.input(&reply, 1);
            assert_eq!(client.state(id), Some(TcpState::Established));
            for p in client.take_output() {
                host.tx.send(p).await.unwrap();
            }
            let (_peer, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            timeout(LIMIT, async {
                while ctx.finished.lock().unwrap().is_none() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let finish = ctx
                .finished
                .lock()
                .unwrap()
                .unwrap()
                .duration_since(start_time);
            if i != 0 {
                eprintln!(
                    "timing_us {delay} {} {}",
                    first.as_micros(),
                    finish.as_micros()
                );
            }
            tun.shutdown().await;
        }
    }
}
