//! Only enabled by the experiment's dev dependency. No control runner,
//! real underlay, resolver, host monitor or enrollment.
use super::{ActorRef, Arc, Context, DataplaneActor, Env, Message, Spawn};
use crate::{
    packetfilter::PacketfilterUpdater, peer_tracker::PeerTracker, policy::NodePolicy,
    retained_bus::Publish, route_updater::RouteUpdater,
};
use ts_dataplane::async_tokio::DataPlane;

struct ReadPlane;

impl Message<ReadPlane> for DataplaneActor {
    type Reply = (Arc<DataPlane>,);

    async fn handle(&mut self, _: ReadPlane, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        (self.dataplane.clone(),)
    }
}

/// In-memory driver for the same peer tracker, packet filter, bus and
/// dataplane actors used by a device. Only the control stream is injected.
pub struct Offline {
    env: Env,
    tracker: ActorRef<PeerTracker>,
    filter: ActorRef<PacketfilterUpdater>,
    routes: ActorRef<RouteUpdater>,
    plane: ActorRef<DataplaneActor>,
}

impl Offline {
    /// Start just the offline subset of the runtime.
    pub async fn start(
        policy: Arc<dyn NodePolicy>,
        state: &ts_keys::PersistState,
    ) -> Result<Self, &'static str> {
        let mut env = Env::new(state.into());
        env.policy = Some(policy);
        let tracker = PeerTracker::spawn(env.clone());
        let filter = PacketfilterUpdater::spawn(env.clone());
        let routes = RouteUpdater::spawn((env.clone(), 1.into()));
        let plane = DataplaneActor::spawn(env.clone());
        tracker
            .wait_for_startup_result()
            .await
            .map_err(|_| "tracker")?;
        filter
            .wait_for_startup_result()
            .await
            .map_err(|_| "filter")?;
        routes
            .wait_for_startup_result()
            .await
            .map_err(|_| "routes")?;
        plane.wait_for_startup_result().await.map_err(|_| "plane")?;
        Ok(Self {
            env,
            tracker,
            filter,
            routes,
            plane,
        })
    }

    /// Drain both publishers and the bus in FIFO order, then synchronize on
    /// the dataplane mailbox. No timing assumptions or background polling.
    pub async fn apply(
        &mut self,
        update: ts_control::StateUpdate,
    ) -> Result<Arc<DataPlane>, &'static str> {
        if let (Some(policy), Some(dns)) = (&self.env.policy, &update.dns) {
            policy.dns(dns.clone());
        }
        let msg = Arc::new(update);
        self.tracker
            .ask(msg.clone())
            .await
            .map_err(|_| "tracking")?;
        self.filter
            .ask(msg.clone())
            .await
            .map_err(|_| "filtering")?;
        self.env
            .bus
            .ask(Publish::unretained(()))
            .await
            .map_err(|_| "bus")?;
        self.routes.ask(msg).await.map_err(|_| "self routes")?;
        self.env
            .bus
            .ask(Publish::unretained(()))
            .await
            .map_err(|_| "route bus")?;
        let (plane,) = self.plane.ask(ReadPlane).await.map_err(|_| "reading")?;
        Ok(plane)
    }

    /// Inject a completed measurement through the production dataplane mailbox.
    pub async fn rtt(
        &self,
        peer: ts_transport::PeerId,
        disco: ts_keys::DiscoPublicKey,
        epoch: u64,
        sample: Option<std::time::Duration>,
    ) -> Result<(), &'static str> {
        self.plane
            .ask(super::PeerRtt {
                peer,
                disco,
                epoch,
                sample,
            })
            .await
            .map_err(|_| "rtt")
    }

    /// Stop every worker and inspect its shutdown result.
    pub async fn shutdown(self) -> Result<(), &'static str> {
        let mut ok = true;
        macro_rules! stop {
            ($actor:expr) => {{
                ok &= $actor.stop_gracefully().await.is_ok();
                ok &= $actor.wait_for_shutdown_result().await.is_ok();
            }};
        }
        stop!(self.tracker);
        stop!(self.filter);
        stop!(self.routes);
        stop!(self.plane);
        stop!(self.env.scheduler);
        stop!(self.env.registry);
        stop!(self.env.bus);
        ok.then_some(()).ok_or("offline shutdown")
    }
}
