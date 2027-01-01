//! Divide already filtered packets between the SDK (outbound connections,
//! local services, explicit UDP sockets) and the endpoint's router stack.
use super::*;
use crate::stack::{self, Forwarder, StackHandle};
use netstack::stack::{parse_ip, PROTO_ICMPV4, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use tokio::sync::mpsc;

pub(super) struct Ingress {
    bound: Mutex<Option<Bound>>,
    output: Arc<Mutex<Option<sdk::OverlayOutput>>>,
    config: system::Config,
    routes: tokio::sync::watch::Sender<system::View>,
    listeners: Weak<udp::Listeners>,
}

struct Bound {
    owner: Arc<StackHandle>,
    input: mpsc::Sender<Vec<u8>>,
    filter: Arc<Mutex<Filter>>,
}

type Tuple = (SocketAddr, SocketAddr);

struct Reservation {
    key: Tuple,
    filter: Arc<Mutex<Filter>>,
    _route: Option<Arc<sdk::FlowLease>>,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.filter.lock().unwrap().outbound.remove(&self.key);
    }
}

struct Filter {
    local: [IpAddr; 2],
    services: Vec<u16>,
    system: bool,
    outbound: std::collections::HashSet<Tuple>,
    builtin: HashMap<Tuple, Instant>,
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
            system: false,
            outbound: Default::default(),
            builtin: Default::default(),
            flows: HashMap::new(),
            sweep: Instant::now(),
        }
    }

    fn observe(&mut self, packet: &[u8], now: Instant) {
        let Some(ip) = parse_ip(packet) else { return };
        if !self.system || ip.protocol != PROTO_TCP || ip.fragmented {
            return;
        }
        let Some(tcp) = packet.get(ip.payload_offset..).filter(|h| h.len() >= 20) else {
            return;
        };
        let local = SocketAddr::new(ip.src, u16::from_be_bytes([tcp[0], tcp[1]]));
        let remote = SocketAddr::new(ip.dst, u16::from_be_bytes([tcp[2], tcp[3]]));
        if self.services.contains(&local.port()) {
            return;
        }
        let key = (remote, local);
        if tcp[13] & 4 != 0 {
            self.builtin.remove(&key);
        } else if tcp[13] & 0x12 == 2 || self.builtin.contains_key(&key) {
            if self.builtin.len() >= 4096 {
                self.builtin
                    .retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(600));
            }
            if self.builtin.len() < 4096 {
                self.builtin.insert(key, now);
            }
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
            return self.system;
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
        if self.outbound.contains(&tuple) {
            return true;
        }
        if self.system {
            if flags & 0x12 == 2 {
                self.builtin.remove(&tuple);
            }
            return !self.builtin.contains_key(&tuple);
        }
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
    fn ready(&self, output: sdk::OverlayOutput) {
        *self.output.lock().unwrap() = Some(output);
    }

    fn stack_output(&self, packet: &[u8]) {
        if self.config.options.system.is_some() {
            if let Some(bound) = self.bound.lock().unwrap().as_ref() {
                bound.filter.lock().unwrap().observe(packet, Instant::now());
            }
        }
    }

    fn wants_routes(&self) -> bool {
        self.config.options.system.is_some()
    }
    fn routes(&self, local: Option<[IpAddr; 2]>, prefixes: &[sdk::IpNet]) {
        if self.config.options.system.is_some() {
            let next = prefixes
                .iter()
                .copied()
                .filter(|n| n.prefix_len() != 0)
                .collect();
            let next = (local, next);
            self.routes.send_if_modified(|current| {
                if *current == next {
                    return false;
                }
                *current = next;
                true
            });
        }
    }

    fn consume(&self, packet: &[u8], _: &sdk::OverlayOutput) -> bool {
        let guard = self.bound.lock().unwrap();
        let Some(bound) = guard.as_ref() else {
            return false;
        };
        if self.config.options.system.is_some() {
            if let Some(ip) = parse_ip(packet).filter(|p| p.protocol == PROTO_UDP) {
                if let Some(ports) = packet.get(ip.payload_offset..).filter(|h| h.len() >= 4) {
                    let addr = SocketAddr::new(ip.dst, u16::from_be_bytes([ports[2], ports[3]]));
                    if self.listeners.upgrade().is_some_and(|l| l.owns(addr)) {
                        return false;
                    }
                }
            }
        }
        if !bound.filter.lock().unwrap().claims(packet, Instant::now()) {
            return false;
        }
        // Congestion is a packet drop, never a second dispatch to smoltcp.
        let _ = bound.input.try_send(packet.to_vec());
        true
    }
}

impl Ingress {
    pub fn new(config: system::Config, listeners: &Arc<udp::Listeners>) -> Self {
        Self {
            bound: Default::default(),
            output: Default::default(),
            config,
            routes: tokio::sync::watch::channel(Default::default()).0,
            listeners: Arc::downgrade(listeners),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        &self,
        engine: Weak<dyn DialContext>,
        tag: String,
        local: [IpAddr; 2],
        services: Vec<u16>,
        idle: Duration,
        activity: Weak<OnDemandController>,
        stop: CancellationToken,
    ) -> Result<(), CoreError> {
        let (tx, mut rx) = mpsc::channel(512);
        let mut filter = Filter::new(local, services);
        filter.system = self.config.options.system.is_some();
        let filter = Arc::new(Mutex::new(filter));
        let (owner, input) = router(
            Router {
                engine: engine.clone(),
                filter: filter.clone(),
            },
            tag.clone(),
            local,
            idle,
            tx,
            self.config.clone(),
        )?;
        system::follow(
            owner.clone(),
            self.routes.subscribe(),
            stop.clone(),
            engine,
            tag,
        )
        .await?;
        let sink = self.output.clone();
        runtime::spawn_scoped(async move {
            loop {
                let packet = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return,
                    p = rx.recv() => match p { Some(p) => p, None => return },
                };
                if let Some(controller) = activity.upgrade() {
                    controller.touch_packet(controller.suspended());
                }
                if let Some(reply) = sink.lock().unwrap().as_ref() {
                    reply.send(packet);
                }
            }
        });
        *self.bound.lock().unwrap() = Some(Bound {
            owner,
            input,
            filter,
        });
        Ok(())
    }

    pub async fn dial(
        &self,
        node: &Node,
        remote: SocketAddr,
        exit: Option<&str>,
    ) -> Result<BoxStream, CoreError> {
        let (owner, filter) = {
            let bound = self.bound.lock().unwrap();
            let b = bound
                .as_ref()
                .ok_or_else(|| msg("Tailscale stack unavailable"))?;
            (b.owner.clone(), b.filter.clone())
        };
        let ip = filter.lock().unwrap().local[usize::from(remote.is_ipv6())];
        let exit = exit.filter(|e| !e.is_empty());
        if exit.is_none() && node.route(remote.ip()).is_none() {
            return Err(msg("no route"));
        }
        let mut seed = [0; 2];
        getrandom::fill(&mut seed).map_err(|_| msg("TCP source selection failed"))?;
        for n in 0..20000 {
            let port = 20000 + (u16::from_be_bytes(seed) % 20000 + n) % 20000;
            let local = SocketAddr::new(ip, port);
            if !node.tcp_port_available(local) {
                continue;
            }
            let key = (remote, local);
            {
                let mut f = filter.lock().unwrap();
                if f.services.contains(&port)
                    || f.flows.contains_key(&key)
                    || f.builtin.contains_key(&key)
                    || f.outbound.iter().any(|(_, a)| *a == local)
                {
                    continue;
                }
                f.outbound.insert(key);
            }
            let mut guard = Reservation {
                key,
                filter: filter.clone(),
                _route: None,
            };
            let route = if let Some(wanted) = exit {
                match node.bind_exit_tcp(local, remote, wanted) {
                    Err("flow port busy") => continue,
                    result => result.map_err(msg)?.map(Arc::new),
                }
            } else {
                None
            };
            guard._route = route.clone();
            let stream = owner
                .dial_bound(remote, Some((port, Box::new(guard))))
                .await?;
            if route.is_some_and(|r| !r.accepts(remote)) {
                return Err(msg("exit revoked"));
            }
            return Ok(stream);
        }
        Err(msg("Tailscale TCP source ports exhausted"))
    }

    pub fn stop(&self) {
        self.bound.lock().unwrap().take();
        self.output.lock().unwrap().take();
    }
}

fn router(
    engine: impl stack::ForwardContext,
    tag: String,
    local: [IpAddr; 2],
    idle: Duration,
    tx: mpsc::Sender<Vec<u8>>,
    config: system::Config,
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
        config.mtu,
        idle,
        Some(forwarder),
        tx,
        config.options,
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
            system::Config::new(&Default::default()),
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
            system::Config::new(&Default::default()),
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

    #[tokio::test]
    async fn congestion_json_first_syn_ack_and_bidirectional_data() {
        for (i, algorithm) in ["reno", "cubic", "bbr"].into_iter().enumerate() {
            let options = super::super::tests::parse(
                &json!({"endpoints":[{
                    "type":"tailscale","tcp_congestion_control":algorithm
                }]})
                .to_string(),
            );
            let config = system::Config::new(&options);
            assert_eq!(
                stack::congestion_control(&config.options.tcp_congestion_control),
                netstack::tcp_engine::CongestionControl::parse(algorithm).unwrap()
            );
            let engine: Arc<dyn DialContext> = Arc::new(super::super::super::tests::StubEngine {});
            let (tx, mut rx) = mpsc::channel(16);
            let (owner, input) = router(
                Arc::downgrade(&engine),
                "ts".into(),
                local(),
                UDP_IDLE,
                tx,
                config,
            )
            .unwrap();
            let remote: SocketAddr = if i == 1 {
                "[fd7a:115c:a1e0::2]:80"
            } else {
                "100.64.0.2:80"
            }
            .parse()
            .unwrap();
            let local = SocketAddr::new(local()[usize::from(remote.is_ipv6())], 21345);
            let filter = Arc::new(Mutex::new(Filter::new(self::local(), vec![])));
            let key = (remote, local);
            filter.lock().unwrap().outbound.insert(key);
            let guard = Reservation {
                filter: filter.clone(),
                key,
                _route: None,
            };
            let application = async {
                let mut stream = owner
                    .dial_bound(remote, Some((local.port(), Box::new(guard))))
                    .await
                    .unwrap();
                stream.write_all(b"data").await.unwrap();
                let mut answer = [0; 4];
                stream.read_exact(&mut answer).await.unwrap();
                assert_eq!(&answer, b"echo");
            };
            let network = async {
                let mut server = TcpEngine::new(TcpEngineConfig::default());
                let first = rx.recv().await.unwrap();
                let ip = parse_ip(&first).unwrap();
                assert_eq!((ip.src, ip.dst), (local.ip(), remote.ip()));
                assert_eq!(
                    &first[ip.payload_offset..ip.payload_offset + 2],
                    &local.port().to_be_bytes()
                );
                let id = server.accept_syn(&first, 0).unwrap();
                let mut sent = false;
                for now in 1..32 {
                    for packet in server.take_output() {
                        assert!(filter.lock().unwrap().claims(&packet, Instant::now()));
                        input.send(packet).await.unwrap();
                    }
                    if sent {
                        return;
                    }
                    let packet = rx.recv().await.unwrap();
                    server.input(&packet, now);
                    if server.read_ready_len(id) >= 4 {
                        assert!(server.is_established(id));
                        assert_eq!(server.read(id, 4, now), b"data");
                        assert_eq!(server.write(id, b"echo", now), 4);
                        sent = true;
                    }
                    server.poll(now);
                }
                panic!("inner TCP did not deliver");
            };
            timeout(Duration::from_secs(5), async {
                tokio::join!(application, network);
            })
            .await
            .unwrap();
        }
    }

    #[test]
    fn system_dispatch_keeps_service_and_sdk_returns_off_tun() {
        let mut f = Filter::new(local(), vec![22]);
        f.system = true;
        let now = Instant::now();
        let remote = "100.64.0.2".parse().unwrap();
        let mut a = TcpEngine::new(TcpEngineConfig::default());
        let mut b = TcpEngine::new(TcpEngineConfig::default());
        a.connect((local()[0], 50123), (remote, 80), 0).unwrap();
        let syn = a.take_output().remove(0);
        b.accept_syn(&syn, 1).unwrap();
        let reply = b.take_output().remove(0);
        assert!(f.claims(&reply, now));
        f.observe(&syn, now);
        assert!(!f.claims(&reply, now));
        b.connect((remote, 64000), (local()[0], 22), 2).unwrap();
        assert!(!f.claims(&b.take_output().remove(0), now));
        assert!(f.claims(
            &common::build_udp_packet(remote, 5001, local()[0], 4444, b"tun"),
            now
        ));
    }
}
