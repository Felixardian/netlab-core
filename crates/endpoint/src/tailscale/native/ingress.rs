//! Divide already filtered packets between the SDK (outbound connections,
//! local services, explicit UDP sockets) and the endpoint's router stack.
use super::*;
use crate::stack::{self, Forwarder, StackHandle};
use netstack::stack::{parse_ip, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use tokio::sync::mpsc;

#[derive(Default)]
pub(super) struct Ingress(Mutex<Option<Bound>>);

struct Bound {
    _owner: Arc<StackHandle>,
    input: mpsc::Sender<Vec<u8>>,
    output: Arc<Mutex<Option<sdk::OverlayOutput>>>,
    filter: Arc<Mutex<Filter>>,
}

struct Filter {
    local: [IpAddr; 2],
    services: Vec<u16>,
    // Pending SYNs are short-lived. The stack owns admitted entries until
    // connection teardown (including RST, timeout and half close).
    flows: HashMap<(SocketAddr, SocketAddr), Option<Instant>>,
    sweep: Instant,
}

impl Filter {
    fn new(local: [IpAddr; 2], services: Vec<u16>) -> Self {
        Self {
            local,
            services,
            flows: HashMap::new(),
            sweep: Instant::now(),
        }
    }

    fn claims(&mut self, packet: &[u8], now: Instant) -> bool {
        let Some(ip) = parse_ip(packet) else {
            return false;
        };
        if ip.fragmented {
            return false;
        }
        let own = self.local.contains(&ip.dst);
        if !own {
            return matches!(
                ip.protocol,
                PROTO_TCP | PROTO_UDP | PROTO_ICMPV4 | PROTO_ICMPV6
            );
        }
        if ip.protocol != PROTO_TCP {
            return false;
        }
        let Some(header) = packet
            .get(ip.payload_offset..)
            .filter(|tcp| tcp.len() >= 20)
        else {
            return false;
        };
        let dst = u16::from_be_bytes([header[2], header[3]]);
        if self.services.contains(&dst) || dst == 0 {
            return false;
        }
        let src = u16::from_be_bytes([header[0], header[1]]);
        let tuple = (SocketAddr::new(ip.src, src), SocketAddr::new(ip.dst, dst));
        let flags = header[13];
        // Never capture an SDK-initiated connection's SYN-ACK. A subsequent
        // ACK is ours only if we previously took the corresponding SYN.
        if flags & 0x12 == 0x12 {
            self.flows.remove(&tuple);
            return false;
        }
        if now.duration_since(self.sweep) >= Duration::from_secs(10) {
            self.flows.retain(|_, pending| {
                pending.is_none_or(|started| {
                    now.saturating_duration_since(started) < Duration::from_secs(30)
                })
            });
            self.sweep = now;
        }
        if self.flows.contains_key(&tuple) {
            return true;
        }
        if flags & 0x17 == 2 && self.flows.len() < 4096 {
            self.flows.insert(tuple, Some(now));
            return true;
        }
        false
    }
}

struct Router {
    engine: Weak<dyn DialContext>,
    filter: Arc<Mutex<Filter>>,
}

impl stack::ForwardContext for Router {
    fn router(&self) -> Option<Arc<dyn DialContext>> {
        self.engine.upgrade()
    }

    fn on_close(&self, src: SocketAddr, dst: SocketAddr) -> Option<Box<dyn FnOnce() + Send>> {
        let key = (src, dst);
        *self.filter.lock().unwrap().flows.get_mut(&key)? = None;
        let filter = self.filter.clone();
        Some(Box::new(move || {
            filter.lock().unwrap().flows.remove(&key);
        }))
    }
}

impl sdk::Ingress for Ingress {
    fn consume(&self, packet: &[u8], reply: &sdk::OverlayOutput) -> bool {
        let mut guard = self.0.lock().unwrap();
        let Some(bound) = guard.as_mut() else {
            return false;
        };
        if !bound.filter.lock().unwrap().claims(packet, Instant::now()) {
            return false;
        }
        *bound.output.lock().unwrap() = Some(reply.clone());
        // Congestion is a packet drop, never a second dispatch to smoltcp.
        let _ = bound.input.try_send(packet.to_vec());
        true
    }
}

impl Ingress {
    pub fn start(
        &self,
        engine: Weak<dyn DialContext>,
        tag: String,
        local: [IpAddr; 2],
        services: Vec<u16>,
        idle: Duration,
    ) -> Result<(), CoreError> {
        let (tx, mut rx) = mpsc::channel(512);
        let filter = Arc::new(Mutex::new(Filter::new(local, services)));
        let (owner, input) = router(
            Router {
                engine,
                filter: filter.clone(),
            },
            tag,
            local,
            idle,
            tx,
        )?;
        let output = Arc::new(Mutex::new(None::<sdk::OverlayOutput>));
        let sink = output.clone();
        runtime::spawn_scoped(async move {
            while let Some(packet) = rx.recv().await {
                if let Some(reply) = sink.lock().unwrap().as_ref() {
                    reply.send(packet);
                }
            }
        });
        *self.0.lock().unwrap() = Some(Bound {
            _owner: owner,
            input,
            output,
            filter,
        });
        Ok(())
    }
    pub fn stop(&self) {
        self.0.lock().unwrap().take();
    }
}

fn router(
    engine: impl stack::ForwardContext,
    tag: String,
    local: [IpAddr; 2],
    idle: Duration,
    tx: mpsc::Sender<Vec<u8>>,
) -> Result<(Arc<StackHandle>, mpsc::Sender<Vec<u8>>), CoreError> {
    let forwarder = Forwarder {
        engine,
        inbound: tag.clone(),
        udp_timeout: idle,
        udp_nat_max: 0,
        udp_mapping: adapter::NatBehavior::EndpointIndependent,
        udp_filtering: adapter::NatBehavior::EndpointIndependent,
        user_lookup: None,
        dst_rewrite: None,
        reply_source: None,
    };
    stack::start_stack_inner(
        tag,
        local
            .into_iter()
            .map(|ip| (ip, if ip.is_ipv4() { 32 } else { 128 }))
            .collect(),
        1280,
        idle,
        Some(forwarder),
        tx,
        Default::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use netstack::tcp_engine::{TcpEngine, TcpEngineConfig};

    fn local() -> [IpAddr; 2] {
        [
            "100.64.0.1".parse().unwrap(),
            "fd7a:115c:a1e0::1".parse().unwrap(),
        ]
    }

    #[test]
    fn only_unmatched_inbound_flows_reach_fallback() {
        let mut filter = Filter::new(local(), vec![22, 43121]);
        let now = Instant::now();
        for (i, src) in ["100.64.0.2", "fd7a:115c:a1e0::2"].into_iter().enumerate() {
            let src = src.parse().unwrap();
            let mut client = TcpEngine::new(TcpEngineConfig::default());
            for port in [22, 43121, 443] {
                client.connect((src, 12345), (local()[i], port), 0).unwrap();
                let mut syn = client.take_output().remove(0);
                let offset = parse_ip(&syn).unwrap().payload_offset;
                assert_eq!(filter.claims(&syn, now), port == 443);
                syn[offset + 13] = 0x10;
                assert_eq!(filter.claims(&syn, now), port == 443);
                syn[offset + 13] = 0x12;
                assert!(!filter.claims(&syn, now));
                syn[offset + 13] = 0x10;
                assert!(!filter.claims(&syn, now));
            }
            assert!(!filter.claims(
                &common::build_udp_packet(src, 8888, local()[i], 53, b"x"),
                now
            ));
        }
        assert!(!filter.claims(&[0; 3], now));
    }

    #[test]
    fn flow_ownership_follows_the_stack_and_expires_unaccepted_syns() {
        use stack::ForwardContext;
        let local = local();
        let filter = Arc::new(Mutex::new(Filter::new(local, vec![])));
        let engine: Arc<dyn DialContext> = Arc::new(super::super::super::tests::StubEngine {});
        let router = Router {
            engine: Arc::downgrade(&engine),
            filter: filter.clone(),
        };
        let now = Instant::now();
        let src = SocketAddr::new("100.64.0.2".parse().unwrap(), 51515);
        let dst = SocketAddr::new(local[0], 443);
        let mut client = TcpEngine::new(TcpEngineConfig::default());
        client
            .connect((src.ip(), src.port()), (dst.ip(), dst.port()), 0)
            .unwrap();
        let mut packet = client.take_output().remove(0);
        assert!(filter.lock().unwrap().claims(&packet, now));
        let closed = router.on_close(src, dst).unwrap();
        packet[33] = 0x10;
        assert!(filter
            .lock()
            .unwrap()
            .claims(&packet, now + Duration::from_secs(100)));
        closed();
        assert!(!filter
            .lock()
            .unwrap()
            .claims(&packet, now + Duration::from_secs(101)));
        packet[33] = 2;
        assert!(filter
            .lock()
            .unwrap()
            .claims(&packet, now + Duration::from_secs(102)));
        packet[33] = 0x10;
        assert!(!filter
            .lock()
            .unwrap()
            .claims(&packet, now + Duration::from_secs(150)));
    }

    #[tokio::test]
    async fn wildcard_tcp_handshake_router_and_loopback_echo() {
        let engine: Arc<dyn DialContext> = Arc::new(super::super::super::tests::StubEngine {});
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = [0; 5];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hello");
            stream.write_all(b"reply").await.unwrap();
        });
        let (tx, mut rx) = mpsc::channel(16);
        let (_owner, input) = router(
            Arc::downgrade(&engine),
            "ts-in".into(),
            local(),
            UDP_IDLE,
            tx,
        )
        .unwrap();
        let mut filter = Filter::new(local(), vec![22]);
        let mut client = TcpEngine::new(TcpEngineConfig::default());
        let id = client
            .connect(
                ("100.64.0.2".parse().unwrap(), 12345),
                (local()[0], port),
                0,
            )
            .unwrap();
        timeout(Duration::from_secs(6), async {
            let mut sent = false;
            let mut now = 1;
            loop {
                for packet in client.take_output() {
                    assert!(filter.claims(&packet, Instant::now()));
                    input.send(packet).await.unwrap();
                }
                let packet = rx.recv().await.unwrap();
                assert_eq!(parse_ip(&packet).unwrap().src, local()[0]);
                client.input(&packet, now);
                if client.is_established(id) && !sent {
                    assert_eq!(client.write(id, b"hello", now), 5);
                    sent = true;
                }
                if client.read_ready_len(id) >= 5 {
                    assert_eq!(client.read(id, 5, now), b"reply");
                    break;
                }
                now += 10;
                client.poll(now);
            }
            responder.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn advertised_udp_preserves_subnet_destination_and_source() {
        let engine: Arc<dyn DialContext> = Arc::new(super::super::super::tests::StubEngine {});
        let (tx, mut rx) = mpsc::channel(16);
        let (_owner, input) = router(
            Arc::downgrade(&engine),
            "ts-in".into(),
            local(),
            UDP_IDLE,
            tx,
        )
        .unwrap();
        let src = "100.64.0.2".parse().unwrap();
        let dst = "10.6.2.5".parse().unwrap();
        let packet = common::build_udp_packet(src, 50001, dst, 5555, b"routed");
        assert!(Filter::new(local(), vec![]).claims(&packet, Instant::now()));
        input.send(packet).await.unwrap();
        let reply = timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip(&reply).unwrap();
        assert_eq!((ip.src, ip.dst), (dst, src));
        assert_eq!(&reply[ip.payload_offset + 8..], b"routed");
    }
}
