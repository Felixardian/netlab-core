use kameo::{
    actor::ActorRef,
    message::{Context, Message, StreamMessage},
};
use ts_derp::RegionId;

use crate::{Error, env::Env, kv};

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("derp_latency");

/// The region with the lowest measured latency, if any.
pub(crate) fn preferred_region(store: &kv::KvStore, owner: ts_kv_store::Owner) -> Option<RegionId> {
    store.DerpLatency.with_iter(owner, |it| {
        it.min_by(|(a_id, a), (b_id, b)| a.total_cmp(b).then(a_id.cmp(b_id)))
            .map(|(id, _)| *id)
    })
}

pub struct DerpLatencyMeasurer {
    env: Env,
}

impl kameo::Actor for DerpLatencyMeasurer {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);
        if env.network.managed() {
            slf.attach_stream(
                tokio_stream::wrappers::WatchStream::from_changes(env.network.subscribe()),
                (),
                (),
            );
        }
        env.register(None, &slf).await?;

        tracing::trace!("derp latency measurer running");

        Ok(Self { env })
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for DerpLatencyMeasurer {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match msg {
            StreamMessage::Next(notifications) if !kv::has_derp_map(&notifications) => return,
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, restarting");
                ctx.stop();
                return;
            }
            _ => {}
        }

        self.measure(ctx).await;
    }
}

impl Message<StreamMessage<slice_underlay::NetworkState, (), ()>> for DerpLatencyMeasurer {
    type Reply = ();
    async fn handle(
        &mut self,
        msg: StreamMessage<slice_underlay::NetworkState, (), ()>,
        ctx: &mut Context<Self, ()>,
    ) {
        if let StreamMessage::Next(state) = msg
            && state == self.env.network.state()
        {
            self.measure(ctx).await;
        }
    }
}

impl DerpLatencyMeasurer {
    async fn measure(&self, ctx: &mut Context<Self, ()>) {
        let state = self.env.network.state();

        let derp_map: ts_control::DerpMap = self.env.kv_store().DerpMap.with_iter(KV_OWNER, |it| {
            it.map(|(id, region)| (*id, region.clone())).collect()
        });
        // TODO(nrc): would be nice for this to use the kv store directly so we don't need to clone the derp map.
        let config = Default::default();
        let latencies = if state.online {
            tokio::select! {
                biased;
                _ = self.env.network.invalidated(state.epoch) => return,
                samples = ts_netcheck::measure_derp_map_with_underlay(&self.env.network, &derp_map, &config) => samples,
            }
        } else {
            Vec::new()
        };

        tracing::trace!(?latencies, "measurement complete");

        let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);
        txn.DerpLatency.clear();
        for result in latencies {
            txn.DerpLatency
                .insert(result.id, result.latency.as_secs_f64());
        }
        if let Err(e) = txn.commit() {
            tracing::error!(error = %e, "DERP latency commit failed");
            ctx.stop();
        }
    }
}
