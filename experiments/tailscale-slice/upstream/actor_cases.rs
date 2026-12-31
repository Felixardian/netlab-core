// Compiled inside a temporary ts_runtime copy. No Device, registration or logout.
use crate::{Env, ErrorKind, Spawn};
use futures_util::FutureExt;
use kameo::{
    Actor,
    actor::ActorRef,
    message::{Context, Message},
};
use std::{
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};
use tokio::time::{Duration, timeout};

struct Echo;
impl Actor for Echo {
    type Args = ();
    type Error = std::convert::Infallible;
    async fn on_start(_: (), _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self)
    }
}
impl Message<u32> for Echo {
    type Reply = u32;
    async fn handle(&mut self, n: u32, _: &mut Context<Self, u32>) -> u32 {
        n
    }
}

fn make_env() -> Env {
    Env::new(ts_keys::PersistState::default().into())
}

mod order_cases;
static TOTAL: AtomicUsize = AtomicUsize::new(0);
static PANICS: AtomicUsize = AtomicUsize::new(0);
async fn scenario(case: &str) -> Result<u32, crate::Error> {
    let env = make_env();
    if case == "drop" {
        // Batch 122: runtime teardown can stop the retained bus before
        // PathDiscoverer::on_stop publishes the cleared best paths.
        let discoverer = crate::path_discoverer::PathDiscoverer::spawn(env.clone());
        discoverer.wait_for_startup_result().await.unwrap();
        env.bus.kill();
        env.bus.wait_for_shutdown().await;
        let _ = discoverer.stop_gracefully().await;
        return Ok(match discoverer.wait_for_shutdown_result().await {
            Ok(_) => 7,
            Err(_) => 0,
        });
    }
    if case == "registry" {
        env.registry.stop_gracefully().await.unwrap();
        env.registry.wait_for_shutdown().await;
        return env.ask::<Echo, _>(None, 7u32, true).await;
    }
    if case == "full" {
        let actor = Echo::prepare_with_mailbox(kameo::mailbox::bounded(1));
        let target = actor.actor_ref();
        env.register(None, target).await.unwrap();
        target.tell(1u32).try_send().unwrap();
        return env.ask::<Echo, _>(None, 7u32, false).await;
    }
    let target = Echo::spawn(());
    if case == "late" {
        let register = async {
            tokio::task::yield_now().await;
            env.register(None, &target).await.unwrap();
        };
        let (response, ()) = tokio::join!(biased; env.ask::<Echo, _>(None, 7u32, true), register);
        return response;
    }
    if case == "missing" {
        return env.ask::<Echo, _>(None, 7u32, false).await;
    }
    env.register(None, &target).await.unwrap();
    if matches!(case, "closed" | "closed-wait") {
        target.stop_gracefully().await.unwrap();
        target.wait_for_shutdown().await;
    }
    env.ask::<Echo, _>(None, 7u32, case == "closed-wait").await
}

// Catch mismatched replies, hung lookups and stale strong references during teardown.
// Only run on the fixed fork. A timed-out lookup must tolerate late registration.
async fn teardown() {
    let env = make_env();
    assert!(
        timeout(
            Duration::from_millis(10),
            env.ask::<Echo, _>(None, 0u32, true)
        )
        .await
        .is_err()
    );
    let target = Echo::spawn(());
    env.register(None, &target).await.unwrap();
    assert_eq!(env.ask::<Echo, _>(None, 1u32, true).await.unwrap(), 1);
    let weak = target.downgrade();
    let requests = futures_util::future::join_all((1..=32u32).map(|n| {
        let env = &env;
        async move {
            match env.ask::<Echo, _>(None, n, n % 2 == 0).await {
                Ok(reply) => assert_eq!(reply, n),
                Err(err) => assert_eq!(err.kind, ErrorKind::ActorGone),
            }
        }
    }));
    let stop = async {
        target.stop_gracefully().await.unwrap();
        target.wait_for_shutdown().await;
        env.registry.stop_gracefully().await.unwrap();
        env.registry.wait_for_shutdown().await;
    };
    tokio::join!(biased; requests, stop);
    drop(target);
    assert!(!weak.is_alive());
    assert!(weak.upgrade().is_none());
    // Stopping a registry with pending waiters must release all their reply channels.
    let env = make_env();
    let wait = env.ask::<Echo, _>(None, 7u32, true);
    let stop = async {
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        env.registry.stop_gracefully().await.unwrap();
        env.registry.wait_for_shutdown().await;
    };
    let (res, ()) = tokio::join!(biased; wait, stop);
    assert_eq!(res.unwrap_err().kind, ErrorKind::ActorGone);
    // Two discoverers closing normally (bus alive) must publish cleanly.
    for _ in 0..2 {
        let env = make_env();
        let discoverer = crate::path_discoverer::PathDiscoverer::spawn(env);
        discoverer.wait_for_startup_result().await.unwrap();
        discoverer.stop_gracefully().await.unwrap();
        assert!(discoverer.wait_for_shutdown_result().await.is_ok());
    }
}

/// Exercise real registry requests with deterministic mailbox states.
pub fn run() {
    std::panic::set_hook(Box::new(|info| {
        let bit = match info.location() {
            Some(p) if p.file().ends_with("kameo-0.21.1/src/error.rs") => match p.line() {
                186 => 1,
                308 => 2,
                305 => 4,
                _ => 8,
            },
            _ => 8,
        };
        TOTAL.fetch_add(1, SeqCst);
        PANICS.fetch_or(bit, SeqCst);
    }));
    let fixed = std::env::args().nth(1).as_deref() == Some("fixed");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(scenarios(fixed));
    drop(rt);
    if fixed {
        assert_eq!(TOTAL.load(SeqCst), 0);
        println!("runtime-drop panics=0");
        order_cases::drop_runtimes();
    }
}

async fn scenarios(fixed: bool) {
    for (case, expected, mask) in [
        ("ok", Ok(7), 0),
        ("late", Ok(7), 0),
        ("missing", Err(ErrorKind::ActorGone), 0),
        ("closed-wait", Err(ErrorKind::ActorGone), 2),
        ("registry", Err(ErrorKind::ActorGone), 1),
        ("closed", Err(ErrorKind::ActorGone), 2),
        ("full", Err(ErrorKind::MailboxFull), 4),
        ("drop", Ok(7), 8),
    ] {
        PANICS.store(0, SeqCst);
        let res = timeout(
            Duration::from_secs(3),
            AssertUnwindSafe(scenario(case)).catch_unwind(),
        )
        .await;
        let observed = PANICS.load(SeqCst);
        assert!(res.is_ok(), "actor scenario timed out");
        let result = res.ok().and_then(Result::ok).map(|v| v.map_err(|e| e.kind));
        println!("{case} sites={observed} result={result:?}");
        if fixed || mask == 0 {
            assert_eq!(observed, 0);
            assert_eq!(result, Some(expected));
        } else {
            assert_eq!(observed & mask, mask);
            assert_eq!(observed & !(mask | 1), 0);
        }
    }
    if fixed {
        order_cases::run().await;
        // Batch 123: a pending Task stopped normally, and a dataplane publish
        // after the bus stops, must both close without panic.
        let task = crate::Task::spawn(std::future::pending::<()>());
        task.stop_gracefully().await.unwrap();
        assert!(task.wait_for_shutdown_result().await.is_ok());
        let env = make_env();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        dataplane.wait_for_startup_result().await.unwrap();
        env.bus.kill();
        env.bus.wait_for_shutdown().await;
        let peers: ts_dataplane::async_tokio::ActivePeers =
            std::sync::Arc::new(std::collections::HashSet::new());
        dataplane
            .ask(kameo::message::StreamMessage::<_, (), ()>::Next(peers))
            .await
            .unwrap();
        assert_eq!(PANICS.load(SeqCst), 0);
        println!("task+dataplane sites=0");
        for _ in 0..32 {
            timeout(Duration::from_secs(3), teardown())
                .await
                .expect("teardown timed out");
            assert_eq!(PANICS.load(SeqCst), 0);
        }
        println!("teardown rounds=32 sites=0");
    }
}
