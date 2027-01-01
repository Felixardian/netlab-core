//! Explicit overlay UDP listeners. smoltcp allows conflicting binds, so
//! inbound sockets and outgoing ephemeral sockets share one device registry.
use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::{sync::mpsc, task::JoinHandle};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(super) struct Listeners {
    state: tokio::sync::Mutex<State>,
}
#[derive(Default)]
struct State {
    next: i64,
    sockets: HashMap<SocketAddr, Weak<sdk::Datagram>>,
    tasks: HashMap<i64, JoinHandle<()>>,
}

impl Drop for State {
    fn drop(&mut self) {
        for task in self.tasks.values() {
            task.abort();
        }
    }
}

fn addresses(address: &str, own: [IpAddr; 2]) -> Result<Vec<SocketAddr>, CoreError> {
    if let Some(port) = address.strip_prefix(':').filter(|port| !port.contains(':')) {
        let port = port.parse().map_err(|_| msg("invalid UDP port"))?;
        return Ok(own.map(|ip| SocketAddr::new(ip, port)).to_vec());
    }
    let addr = address
        .parse::<SocketAddr>()
        .map_err(|_| msg("expected overlay IP:port or :port"))?;
    let ip = if addr.ip().is_unspecified() {
        own[usize::from(addr.is_ipv6())]
    } else {
        addr.ip()
    };
    if !own.contains(&ip) {
        return Err(msg("UDP listener requires an address of this node"));
    }
    Ok(vec![SocketAddr::new(ip, addr.port())])
}

impl State {
    #[cfg(test)]
    fn reserve(&mut self, binds: &mut [SocketAddr]) -> Result<(), CoreError> {
        self.reserve_checked(binds, |_| true)
    }
    fn reserve_checked(
        &mut self,
        binds: &mut [SocketAddr],
        free: impl Fn(SocketAddr) -> bool,
    ) -> Result<(), CoreError> {
        self.sockets.retain(|_, s| s.strong_count() != 0);
        let available = |port| {
            binds.iter().all(|a| {
                free(SocketAddr::new(a.ip(), port))
                    && !self.sockets.contains_key(&SocketAddr::new(a.ip(), port))
            })
        };
        if binds[0].port() == 0 {
            let mut seed = [0; 2];
            getrandom::fill(&mut seed).map_err(|_| msg("UDP bind: no entropy"))?;
            let first = u16::from_be_bytes(seed);
            let port = (0..16384)
                .map(|n| 49152 + (first.wrapping_add(n) % 16384))
                .find(|p| available(*p))
                .ok_or_else(|| msg("UDP ephemeral ports exhausted"))?;
            for bind in binds {
                bind.set_port(port);
            }
        } else if !available(binds[0].port()) {
            return Err(msg("overlay UDP address already in use"));
        }
        Ok(())
    }
    async fn bind(
        &mut self,
        node: &Node,
        mut binds: Vec<SocketAddr>,
    ) -> Result<Vec<Arc<sdk::Datagram>>, CoreError> {
        self.reserve_checked(&mut binds, |addr| node.udp_port_available(addr))?;
        let mut result = Vec::new();
        for addr in binds {
            let socket = Arc::new(node.udp_bind(addr).await.map_err(msg)?);
            self.sockets.insert(addr, Arc::downgrade(&socket));
            result.push(socket);
        }
        Ok(result)
    }
}

impl Listeners {
    // Never hand a packet to the kernel while a bind is in progress.
    pub(super) fn owns(&self, addr: SocketAddr) -> bool {
        self.state.try_lock().map_or(true, |s| {
            s.sockets.get(&addr).is_some_and(|s| s.strong_count() != 0)
        })
    }

    pub async fn ephemeral(
        &self,
        node: &Node,
        ip: IpAddr,
    ) -> Result<Arc<sdk::Datagram>, CoreError> {
        Ok(self
            .state
            .lock()
            .await
            .bind(node, vec![(ip, 0).into()])
            .await?
            .remove(0))
    }
    pub async fn listen(&self, native: &Native, address: &str) -> Result<i64, CoreError> {
        let lease = native.lease().await?;
        let own = native
            .node
            .snapshot()
            .ok_or_else(|| msg("native Tailscale offline"))?
            .me
            .ips;
        let binds = addresses(address, own)?;
        let mut state = self.state.lock().await;
        let sockets = state.bind(&native.node, binds).await?;
        let id = state.install(
            sockets,
            native.engine.clone(),
            native.tag.clone(),
            native.idle.unwrap_or(super::UDP_IDLE),
            native.stop.clone(),
            Some(lease),
        )?;
        Ok(id)
    }
    pub async fn close(&self, id: i64) -> Result<(), CoreError> {
        let mut state = self.state.lock().await;
        let task = state
            .tasks
            .remove(&id)
            .ok_or_else(|| msg("unknown UDP listener"))?;
        task.abort();
        let _ = task.await;
        Ok(())
    }
}

impl State {
    fn install(
        &mut self,
        mut sockets: Vec<Arc<sdk::Datagram>>,
        engine: Weak<dyn DialContext>,
        tag: String,
        idle: Duration,
        stop: CancellationToken,
        lease: Option<crate::on_demand::OnDemandLease>,
    ) -> Result<i64, CoreError> {
        self.tasks.retain(|_, task| !task.is_finished());
        let id = self
            .next
            .checked_add(1)
            .ok_or_else(|| msg("listener ids exhausted"))?;
        self.next = id;
        let task = runtime::spawn_scoped(async move {
            let _lease = lease;
            let one = sockets.remove(0);
            tokio::select! {
                _ = stop.cancelled() => {},
                _ = serve(one, &engine, &tag, idle) => {},
                _ = async {
                    if let Some(two) = sockets.pop() {
                        serve(two, &engine, &tag, idle).await
                    } else {
                        std::future::pending::<()>().await
                    }
                } => {},
            }
        });
        self.tasks.insert(id, task);
        Ok(id)
    }
}

async fn serve(
    socket: Arc<sdk::Datagram>,
    engine: &Weak<dyn DialContext>,
    tag: &str,
    idle: Duration,
) {
    let local = socket.local_addr();
    let host = if local.is_ipv4() {
        Ipv4Addr::LOCALHOST.to_string()
    } else {
        Ipv6Addr::LOCALHOST.to_string()
    };
    let dst = UdpAddr::new(host, local.port());
    let mut replies = tokio::task::JoinSet::new();
    loop {
        let Ok((src, payload)) = socket.recv_from_bytes().await else {
            return;
        };
        while replies.try_join_next().is_some() {}
        if replies.len() >= 1024 {
            continue;
        }
        let Some(router) = engine.upgrade() else {
            return;
        };
        let (tx, mut rx) = mpsc::channel::<(UdpAddr, Vec<u8>)>(64);
        let weak = Arc::downgrade(&socket);
        let tag = tag.to_owned();
        let dst = dst.clone();
        replies.spawn(async move {
            let forward = async {
                let _ = router
                    .udp_forward(
                        &tag,
                        (src.ip(), src.port()),
                        &dst,
                        &payload,
                        idle,
                        adapter::NatBehavior::EndpointIndependent,
                        adapter::NatBehavior::EndpointIndependent,
                        0,
                        adapter::ReplySink::Channel(tx),
                    )
                    .await;
            };
            let reply = async {
                while let Ok(Some((_, data))) = timeout(idle, rx.recv()).await {
                    let Some(socket) = weak.upgrade() else { break };
                    if socket.send_to(src, &data).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(forward, reply);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ts_netstack_smoltcp::{netcore::NetstackControl, piped_pair, CreateSocket, HasChannel};

    #[tokio::test]
    async fn explicit_listener_round_trip_conflicts_and_close() {
        let (a, b) = piped_pair(Default::default());
        let (ca, cb) = (a.command_channel(), b.command_channel());
        let tasks = [a.spawn_tokio(), b.spawn_tokio()];
        let own = [
            "100.64.0.1".parse().unwrap(),
            "fd7a:115c:a1e0::1".parse().unwrap(),
        ];
        let peer = [
            "100.64.0.2".parse().unwrap(),
            "fd7a:115c:a1e0::2".parse().unwrap(),
        ];
        let engine: Arc<dyn DialContext> = Arc::new(super::super::super::tests::StubEngine {});
        let listeners = Listeners::default();
        timeout(Duration::from_secs(5), async {
            ca.set_ips(own).await.unwrap();
            cb.set_ips(peer).await.unwrap();
            assert!(addresses("127.0.0.1:9999", own).is_err());
            assert!(addresses("example.invalid:9999", own).is_err());
            assert_eq!(
                addresses("[::]:80", own).unwrap(),
                [SocketAddr::new(own[1], 80)]
            );
            let mut binds = addresses(":0", own).unwrap();
            let id = {
                let mut state = listeners.state.lock().await;
                state.reserve(&mut binds).unwrap();
                assert_ne!(binds[0].port(), 0);
                assert_eq!(binds[0].port(), binds[1].port());
                let mut sockets = Vec::new();
                for addr in &binds {
                    let socket = Arc::new(ca.udp_bind(*addr).await.unwrap());
                    state.sockets.insert(*addr, Arc::downgrade(&socket));
                    sockets.push(socket);
                }
                assert!(state.reserve(&mut binds).is_err());
                state
                    .install(
                        sockets,
                        Arc::downgrade(&engine),
                        "ts-in".into(),
                        UDP_IDLE,
                        CancellationToken::new(),
                        None,
                    )
                    .unwrap()
            };
            for i in 0..2 {
                let socket = cb.udp_bind((peer[i], 8080).into()).await.unwrap();
                socket.send_to(binds[i], b"loop").await.unwrap();
                let (from, body) = socket.recv_from_bytes().await.unwrap();
                assert_eq!(from, binds[i]);
                assert_eq!(&body[..], b"loop");
            }
            listeners.close(id).await.unwrap();
            assert!(listeners.close(id).await.is_err());
            assert!(listeners.state.lock().await.reserve(&mut binds).is_ok());
        })
        .await
        .unwrap();
        for task in tasks {
            task.abort();
        }
    }
}
