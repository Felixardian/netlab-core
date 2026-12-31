use std::{
    ops::ControlFlow,
    sync::Arc,
    time::{Duration, Instant},
};

use futures::FutureExt;
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message, StreamMessage},
};
use smol_str::SmolStr;
use tokio::sync::{Mutex, watch};
use ts_control::DerpRegion;
use ts_dataplane::async_tokio::{FromUnderlay, Rx, ToUnderlay, Tx};
use ts_derp::RegionId;
use ts_keys::NodeKeyPair;
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, DynEndpoint, UnderlayTransport, UnderlayTransportId};

use crate::{
    Task,
    dataplane::{DataplaneActor, NewUnderlayTransport},
    derp_latency,
    env::Env,
    kv,
    multiderp::{Multiderp, SetRegionTransportId},
    task::ErasedTask,
};

#[derive(Clone)]
pub struct Args {
    pub region_id: RegionId,
    pub region: DerpRegion,
    pub env: Env,
}

/// Single-region derp client.
pub struct Uniderp {
    /// Current state to spawn a runner task.
    ///
    /// Retained here because we may need to kill and restart the runner if we get updated region
    /// info.
    runner_state: Runner,

    /// The transport id this region is responsible for.
    transport_id: UnderlayTransportId,

    /// The task runner handling the transport for this region.
    task: ActorRef<ErasedTask>,

    home_derp_tx: watch::Sender<bool>,

    env: Env,
}

impl Uniderp {
    pub fn name(region_id: RegionId) -> SmolStr {
        smol_str::format_smolstr!("derp_region:{region_id}")
    }
}

#[kameo::messages]
impl Uniderp {
    #[message]
    pub fn transport_id(&self) -> Option<UnderlayTransportId> {
        Some(self.transport_id)
    }
}

async fn start_runner(mut runner: Runner) {
    let network = runner.network.clone();
    // Keep the home/traffic policy of run(). Drop both pending dials and
    // established transports on generation change before selecting a new one.
    while let Ok(state) = network.online().await {
        tokio::select! {
            biased;
            _ = network.invalidated(state.epoch) => continue,
            result = runner.run() => match result {
                Ok(()) => return,
                Err(e) => {
                    tracing::error!(error=%e, region_id=%runner.region_id, "running derp client");
                    if !network.managed() { return; }
                    tokio::select! {
                        _ = network.invalidated(state.epoch) => {},
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                    }
                }
            }
        }
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("uniderp");

impl kameo::Actor for Uniderp {
    type Args = Args;
    type Error = crate::Error;

    async fn on_start(args: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        args.env.subscribe_store::<kv::DerpLatency>(&slf, KV_OWNER);

        let (home_derp_tx, home_derp_rx) = watch::channel(false);

        let (transport_id, from_dataplane, to_dataplane) = args
            .env
            .ask::<DataplaneActor, _>(Option::<SmolStr>::None, NewUnderlayTransport, true)
            .await?;

        args.env
            .ask::<Multiderp, _>(
                None,
                SetRegionTransportId(args.region_id, Some(transport_id)),
                true,
            )
            .await?;

        let runner = Runner {
            network: args.env.network.clone(),
            region_id: args.region_id,
            region: args.region,
            transport_id,
            home_derp_rx,
            to_dataplane,
            keys: args.env.keys.node_keys.clone(),
            from_dataplane: Arc::new(Mutex::new(from_dataplane)),
        };

        let task = Task::spawn_link(&slf, start_runner(runner.clone()).boxed()).await;

        args.env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);

        args.env
            .register(Some(Self::name(args.region_id)), &slf)
            .await?;

        Ok(Self {
            runner_state: runner,
            transport_id,
            home_derp_tx,
            task,
            env: args.env,
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.env
            .tell::<Multiderp, _>(
                None,
                SetRegionTransportId(self.runner_state.region_id, None),
            )
            .await?;

        Ok(())
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for Uniderp {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_derp_latency(&notifications) {
                    let preferred = derp_latency::preferred_region(self.env.kv_store(), KV_OWNER);
                    self.home_derp_tx.send_if_modified(|x| {
                        let new_val = preferred == Some(self.runner_state.region_id);
                        let changed = new_val != *x;
                        *x = new_val;

                        changed
                    });
                }

                if kv::has_derp_map(&notifications) {
                    let Some(region) = self
                        .env
                        .kv_store()
                        .DerpMap
                        .get(KV_OWNER, &self.runner_state.region_id)
                    else {
                        tracing::debug!(
                            region_id = ?self.runner_state.region_id,
                            "derp region disappeared from map, stopping"
                        );
                        ctx.stop();
                        return;
                    };

                    if self.runner_state.region != region {
                        tracing::debug!(id = %self.runner_state.region_id, "region changed, restarting task");
                        self.runner_state.region = region;

                        self.task.unlink(ctx.actor_ref()).await;
                        let _ = self.task.stop_gracefully().await;
                        self.task
                            .wait_for_shutdown_with_result(|e| {
                                if let Err(e) = e {
                                    tracing::error!(error = ?e, "shutting down derp task on region update");
                                }
                            })
                            .await;

                        self.task = Task::spawn_link(
                            ctx.actor_ref(),
                            start_runner(self.runner_state.clone()).boxed(),
                        )
                        .await;
                    }
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, restarting");
                ctx.stop();
            }
            _ => {}
        }
    }
}

#[derive(Clone)]
struct Runner {
    network: slice_underlay::Underlay,
    region_id: RegionId,
    region: DerpRegion,
    transport_id: UnderlayTransportId,
    home_derp_rx: watch::Receiver<bool>,
    to_dataplane: Tx<FromUnderlay>,
    from_dataplane: Arc<Mutex<Rx<ToUnderlay>>>,
    keys: NodeKeyPair,
}

enum Activity {
    Home,
    Packet(DynEndpoint, Vec<PacketMut>),
}

impl Runner {
    const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(10);

    #[tracing::instrument(skip_all, fields(region_id = %self.region_id))]
    async fn run(&mut self) -> Result<(), ts_derp::Error> {
        loop {
            let pending = match self.wait_for_activity().await {
                Some(Activity::Packet(ep, packets)) => Some((ep, packets)),
                Some(Activity::Home) => None,
                None => return Ok(()),
            };
            let transport = self.connect(pending).await?;
            if self.run_transport(transport).await?.is_break() {
                return Ok(());
            }
        }
    }

    #[tracing::instrument(skip_all, level = "trace")]
    async fn wait_for_activity(&mut self) -> Option<Activity> {
        tracing::trace!("waiting for packet activity or for this to become home derp");

        let mut from_dataplane = self.from_dataplane.lock().await;

        loop {
            if self.home_derp_rx.has_changed().is_err() || from_dataplane.is_closed() {
                return None;
            }
            if *self.home_derp_rx.borrow_and_update() {
                return Some(Activity::Home);
            }
            tokio::select! {
                changed = self.home_derp_rx.changed() => {
                    changed.ok()?;
                    tracing::trace!(is_home_derp = *self.home_derp_rx.borrow());
                },

                from_net = from_dataplane.recv() => {
                    tracing::trace!("received packet to send");
                    return from_net.map(|(ep, packets)| Activity::Packet(ep, packets));
                }
            }
        }
    }

    #[tracing::instrument(skip_all, level = "trace")]
    async fn connect(
        &self,
        pending: Option<(DynEndpoint, Vec<PacketMut>)>,
    ) -> Result<impl UnderlayTransport<Error = ts_derp::Error> + 'static, ts_derp::Error> {
        tracing::trace!("establishing derp connection");

        let transport = ts_derp::DefaultClient::connect_with_underlay(
            &self.network,
            &self.region.servers,
            &self.keys,
        )
        .await?;

        if let Some((info, pending)) = pending {
            tracing::trace!("sending queued packet");
            transport.send([(info, pending)]).await?;
        }

        Ok(transport)
    }

    #[tracing::instrument(skip_all, fields(transport_id = ?self.transport_id), level = "trace")]
    async fn run_transport(
        &mut self,
        transport: impl UnderlayTransport<Error = ts_derp::Error>,
    ) -> Result<ControlFlow<()>, ts_derp::Error> {
        let mut last_activity = Instant::now();
        let mut from_dataplane = self.from_dataplane.lock().await;

        loop {
            let span = tracing::trace_span!("derp_loop");

            let inactivity_timeout =
                (!*self.home_derp_rx.borrow()).then(|| last_activity + Self::INACTIVITY_TIMEOUT);

            tokio::select! {
                from_derp = transport.recv() => {
                    last_activity = Instant::now();

                    for ret in from_derp.batch_iter() {
                        let (ep, pkts) = ret?;
                        let pkts = pkts.into_iter().collect::<Vec<_>>();

                        tracing::trace!(parent: &span, ?ep, len = pkts.len(), "packets from derp server");

                        let Ok(()) = self.to_dataplane.send((self.transport_id, ep, pkts)) else {
                            tracing::error!(parent: &span, "underlay receive channel closed");
                            return Ok(ControlFlow::Break(()));
                        };
                    }
                },

                from_net = from_dataplane.recv() => {
                    last_activity = Instant::now();

                    let Some((ep, pkts)) = from_net else {
                        tracing::warn!(parent: &span, "transport queue closed");
                        return Ok(ControlFlow::Break(()));
                    };

                    tracing::trace!(parent: &span, ?ep, packets = pkts.len(), "packets to derp server");

                    transport.send([(ep, pkts)]).await?;
                },

                _ = option_timeout(inactivity_timeout) => {
                    if !*self.home_derp_rx.borrow_and_update() {
                        tracing::trace!(parent: &span, "timed out and not home derp, closing derp conn");
                        return Ok(ControlFlow::Continue(()));
                    }
                },

                changed = self.home_derp_rx.changed() => {
                    if changed.is_err() { return Ok(ControlFlow::Break(())); }
                    tracing::trace!(is_home_derp = *self.home_derp_rx.borrow());
                },
            }
        }
    }
}

async fn option_timeout(duration: Option<Instant>) {
    match duration {
        Some(dur) => tokio::time::sleep_until(dur.into()).await,
        None => core::future::pending().await,
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;
    use tokio::sync::mpsc::unbounded_channel;

    use crate::{
        direct::DirectActor,
        peer_tracker::{PeerState, PeerTracker},
    };
    use slice_underlay::{
        NetworkEvent::*, ProtectHook, Resolver, SocketHandle, SocketKind, Underlay,
    };
    use tokio::sync::mpsc::UnboundedSender;

    struct Host(UnboundedSender<(SocketKind, u64)>);
    impl ProtectHook for Host {
        fn protect(&self, _: SocketHandle<'_>, kind: SocketKind, epoch: u64) -> bool {
            self.0.send((kind, epoch)).unwrap();
            // Allow binding, reject every TCP attempt before connect.
            kind == SocketKind::Udp
        }
    }
    impl Resolver for Host {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            _: u64,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = std::io::Result<Vec<std::net::IpAddr>>> + Send + 'a>,
        > {
            Box::pin(async { Err(std::io::ErrorKind::AddrNotAvailable.into()) })
        }
    }

    struct Observer(UnboundedSender<()>);
    impl kameo::Actor for Observer {
        type Args = (Env, UnboundedSender<()>);
        type Error = crate::Error;
        async fn on_start(
            (env, out): Self::Args,
            slf: ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            env.subscribe::<Arc<PeerState>>(&slf).await?;
            Ok(Self(out))
        }
    }
    impl Message<Arc<PeerState>> for Observer {
        type Reply = ();
        async fn handle(&mut self, _: Arc<PeerState>, _: &mut Context<Self, ()>) {
            let _ = self.0.send(());
        }
    }

    #[tokio::test]
    async fn real_network_events_rebind_refresh_and_restart_a_home_runner() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let (out, mut attempts) = unbounded_channel();
            let host = Arc::new(Host(out));
            let mut env = Env::new(ts_keys::PersistState::default().into());
            let network = Underlay::new(host.clone(), host);
            env.network = network.clone();
            let (observed, mut peers) = unbounded_channel();
            let observer = Observer::spawn((env.clone(), observed));
            observer.wait_for_startup_result().await.unwrap();
            let tracker = PeerTracker::spawn(env.clone());
            tracker.wait_for_startup_result().await.unwrap();
            let plane = crate::dataplane::DataplaneActor::spawn(env.clone());
            plane.wait_for_startup_result().await.unwrap();
            let direct = DirectActor::spawn(env.clone());
            direct
                .wait_for_startup_with_result(|result| assert!(result.is_ok()))
                .await;
            peers.recv().await.unwrap(); // retained initial offline snapshot
            let (_watch_tx, home_derp_rx) = watch::channel(true);
            let (_tx, rx) = unbounded_channel();
            let (to_dataplane, _down) = unbounded_channel();
            let mut runner = Runner {
                network: env.network.clone(),
                region_id: RegionId(std::num::NonZeroU32::MIN),
                region: DerpRegion {
                    info: ts_derp::RegionInfo {
                        name: String::new(),
                        code: String::new(),
                        no_measure_no_home: false,
                    },
                    servers: vec![],
                },
                transport_id: 0.into(),
                home_derp_rx,
                to_dataplane,
                from_dataplane: Arc::new(Mutex::new(rx)),
                keys: env.keys.node_keys.clone(),
            };

            let mut server = ts_derp::ServerConnInfo::default_from_url(
                &"https://offline.invalid".parse().unwrap(),
            )
            .unwrap();
            server.ipv4 = ts_derp::IpUsage::FixedAddr(std::net::Ipv4Addr::LOCALHOST);
            server.ipv6 = ts_derp::IpUsage::Disable;
            runner.region.servers.push(server);
            let task = tokio::spawn(start_runner(runner));
            for (epoch, event) in [
                (1, Up),
                (2, DefaultChanged),
                (3, DnsChanged),
                (4, Down),
                (5, DnsChanged),
                (6, Up),
            ] {
                network.publish(epoch, event).unwrap();
                peers.recv().await.unwrap();
                if matches!(epoch, 4 | 5) {
                    assert!(attempts.try_recv().is_err());
                } else {
                    let mut udp = 0;
                    let mut tcp = 0;
                    for _ in 0..3 {
                        let (kind, generation) = attempts.recv().await.unwrap();
                        assert_eq!(epoch, generation);
                        match kind {
                            SocketKind::Tcp => tcp += 1,
                            SocketKind::Udp => udp += 1,
                        }
                    }
                    assert_eq!((udp, tcp), (2, 1));
                    assert_eq!(network.last_protect_failure(), Some(epoch));
                }
            }
            network.close();
            task.await.unwrap();
            direct.kill();
            tracker.kill();
            plane.kill();
            observer.kill();
            direct.wait_for_shutdown().await;
        })
        .await
        .expect("actor bridge stalled");
    }

    #[tokio::test]
    async fn closure_ends_runner_but_no_servers_is_an_error() {
        let env = Env::new(ts_keys::PersistState::default().into());
        for first in 0..3 {
            let (watch_tx, home_derp_rx) = watch::channel(first != 1);
            let (tx, rx) = unbounded_channel();
            let (to_dataplane, _down) = unbounded_channel();
            let mut runner = Runner {
                network: env.network.clone(),
                region_id: RegionId(std::num::NonZeroU32::MIN),
                region: DerpRegion {
                    info: ts_derp::RegionInfo {
                        name: String::new(),
                        code: String::new(),
                        no_measure_no_home: false,
                    },
                    servers: vec![],
                },
                transport_id: 0.into(),
                home_derp_rx,
                to_dataplane,
                from_dataplane: Arc::new(Mutex::new(rx)),
                keys: env.keys.node_keys.clone(),
            };
            match first {
                0 => drop(watch_tx),
                1 => drop(tx),
                _ => {}
            }
            let outcome = tokio::time::timeout(Duration::from_secs(1), runner.run())
                .await
                .expect("runner stuck");
            if first == 2 {
                assert!(matches!(outcome, Err(ts_derp::Error::IoFailure(e))
                    if e.kind() == std::io::ErrorKind::NotConnected));
            } else {
                assert!(outcome.is_ok());
            }
        }
    }
}
