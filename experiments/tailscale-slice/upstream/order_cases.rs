//! Only compiled in the offline comparison harness.
use super::*;
use crate::env::RegForwarded;
use kameo::error::{ActorStopReason, SendError};
use std::sync::Arc;
use ts_dataplane::async_tokio::ActivePeers;
use ts_transport::PeerId;

// Exercise the same two-hop forward as Runtime, including reply-channel recovery.
struct Proxy(Env);
impl Actor for Proxy {
    type Args = Env;
    type Error = std::convert::Infallible;
    async fn on_start(env: Env, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(env))
    }
}
impl Message<u32> for Proxy {
    type Reply = RegForwarded<Echo, u32>;
    async fn handle(&mut self, n: u32, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.0.forward(ctx, None, n).await
    }
}

// A forwarding error must return both the message and the usable reply sender.
impl Message<(ActorRef<Echo>, u32)> for Echo {
    type Reply = kameo::reply::DelegatedReply<u32>;
    async fn handle(
        &mut self,
        (target, n): (ActorRef<Echo>, u32),
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (delegated, reply) = ctx.reply_sender();
        let reply = reply.expect("request requires reply");
        let result = if n == 1 {
            tokio::task::spawn_blocking(move || target.ask(n).blocking_forward(reply))
                .await
                .expect("blocking forward")
        } else {
            target
                .ask(n)
                .mailbox_timeout(Duration::from_millis(5))
                .forward(reply)
                .await
        };
        let (msg, sender) = match result {
            Err(SendError::ActorNotRunning(pair)) if n <= 2 => pair,
            Err(SendError::Timeout(Some(pair))) if n == 3 => pair,
            _ => panic!("unexpected forward outcome"),
        };
        assert_eq!(n, msg);
        sender.send(msg);
        delegated
    }
}

async fn forwarding() {
    let env = make_env();
    let target = Echo::spawn(());
    assert!(env.register(None, &target).await.is_ok());
    let proxy = Proxy::spawn(env.clone());
    assert!(matches!(proxy.ask(11u32).await, Ok(11)));
    assert!(target.stop_gracefully().await.is_ok());
    target.wait_for_shutdown().await;
    assert!(matches!(
        proxy.ask(14u32).await,
        Err(SendError::HandlerError(SendError::HandlerError(
            SendError::ActorNotRunning(14)
        )))
    ));
    let relay = Echo::spawn(());
    for n in [1u32, 2] {
        assert!(matches!(relay.ask((target.clone(), n)).await, Ok(x) if x == n));
    }
    let full = Echo::prepare_with_mailbox(kameo::mailbox::bounded(1));
    assert!(full.actor_ref().tell(0u32).try_send().is_ok());
    assert!(matches!(
        relay.ask((full.actor_ref().clone(), 3u32)).await,
        Ok(3)
    ));
    env.registry.kill();
    env.registry.wait_for_shutdown().await;
    for n in [12u32, 13] {
        let response = proxy.ask(n).await;
        assert!(matches!(
            response,
            Err(SendError::HandlerError(SendError::ActorNotRunning(_)))
        ));
    }
    assert!(proxy.stop_gracefully().await.is_ok());
    assert!(matches!(
        proxy.wait_for_shutdown_result().await,
        Ok(ActorStopReason::Normal)
    ));
}

async fn reordered(order: [u8; 3]) {
    let env = make_env();
    let paths = crate::path_discoverer::PathDiscoverer::spawn(env.clone());
    assert!(paths.wait_for_startup_result().await.is_ok());
    let worker = crate::Task::spawn(std::future::pending::<()>());
    assert!(worker.wait_for_startup_result().await.is_ok());
    for (step, component) in order.into_iter().enumerate() {
        match component {
            0 => {
                env.bus.kill();
                env.bus.wait_for_shutdown().await;
            }
            1 => {
                env.registry.kill();
                env.registry.wait_for_shutdown().await;
            }
            2 => {
                env.scheduler.kill();
                env.scheduler.wait_for_shutdown().await;
            }
            _ => unreachable!(),
        }
        if step == 0 {
            // A queued active-peer event can still spawn a child after a dependency stops.
            let active: ActivePeers = Arc::new([PeerId(1)].into_iter().collect());
            assert!(paths.ask(active).await.is_ok());
        }
        if step == 1 {
            assert!(worker.stop_gracefully().await.is_ok());
        }
    }
    let _ = paths.stop_gracefully().await;
    assert!(matches!(
        paths.wait_for_shutdown_result().await,
        Ok(ActorStopReason::Normal)
    ));
    assert!(matches!(
        worker.wait_for_shutdown_result().await,
        Ok(ActorStopReason::Normal)
    ));
}

async fn lifecycle() {
    let env = make_env();
    let (created, actor) = env
        .ensure::<Echo, _, _>(None, async || {})
        .await
        .expect("create");
    assert!(created);
    let (again, same) = env
        .ensure::<Echo, _, _>(None, async || {})
        .await
        .expect("reuse");
    assert!(!again);
    assert_eq!(actor.id(), same.id());
    assert!(actor.stop_gracefully().await.is_ok());
    actor.wait_for_shutdown().await;
    let (replaced, new) = env
        .ensure::<Echo, _, _>(None, async || {})
        .await
        .expect("replace");
    assert!(replaced);
    assert_ne!(actor.id(), new.id());
    for present in [true, false] {
        let previous = env
            .registry
            .ask(crate::registry::Unregister::<Echo>::new(None))
            .await
            .expect("unregister");
        assert_eq!(previous.is_some(), present);
    }
    assert!(
        matches!(env.ask::<Echo, _>(None, 4u32, false).await, Err(e) if e.kind == ErrorKind::ActorGone)
    );
}

pub(super) async fn run() {
    let limit = Duration::from_secs(5);
    timeout(limit, forwarding())
        .await
        .expect("forward timed out");
    timeout(limit, lifecycle())
        .await
        .expect("registry lifecycle timed out");
    assert_eq!(TOTAL.load(SeqCst), 0);
    println!("forward+registry panics=0");
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        timeout(limit, reordered(order))
            .await
            .expect("permutation timed out");
        assert_eq!(TOTAL.load(SeqCst), 0);
    }
    println!("reordered permutations={} panics=0", orders.len());
}

// Deliberately leave an entered worker pending as the multithread runtime drops.
// The sender is owned by the worker future and must be dropped before we return.
pub(super) fn drop_runtimes() {
    for round in 0..32 {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("threaded runtime");
        let (released, mut receiver) = tokio::sync::oneshot::channel::<()>();
        rt.block_on(async {
            timeout(Duration::from_secs(3), async {
                let (started, ready) = tokio::sync::oneshot::channel();
                let worker = crate::Task::spawn(async move {
                    let _held = released;
                    assert!(started.send(()).is_ok());
                    std::future::pending::<()>().await;
                });
                assert!(ready.await.is_ok());
                assert!(worker.wait_for_startup_result().await.is_ok());
                let env = make_env();
                let paths = crate::path_discoverer::PathDiscoverer::spawn(env.clone());
                assert!(paths.wait_for_startup_result().await.is_ok());
                // Mix cancellation, queued stop and runtime-first disposal.
                match round % 4 {
                    0 => env.bus.kill(),
                    1 => worker.kill(),
                    2 => assert!(worker.stop_gracefully().await.is_ok()),
                    _ => {}
                }
                if round % 2 == 0 {
                    assert!(paths.stop_gracefully().await.is_ok());
                }
            })
            .await
            .expect("pending runtime setup");
        });
        drop(rt);
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
        assert_eq!(TOTAL.load(SeqCst), 0);
    }
    println!("threaded runtime-drop rounds=32 released=32 panics=0");
}
