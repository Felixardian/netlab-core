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

static PANICS: AtomicUsize = AtomicUsize::new(0);
async fn scenario(case: &str) -> Result<u32, crate::Error> {
    let env = Env::new(ts_keys::PersistState::default().into());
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

/// Exercise real registry requests with deterministic mailbox states.
pub async fn run() {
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
        PANICS.fetch_or(bit, SeqCst);
    }));
    let fixed = std::env::args().nth(1).as_deref() == Some("fixed");
    for (case, expected, mask) in [
        ("ok", Ok(7), 0),
        ("late", Ok(7), 0),
        ("missing", Err(ErrorKind::ActorGone), 0),
        ("closed-wait", Err(ErrorKind::ActorGone), 2),
        ("registry", Err(ErrorKind::ActorGone), 1),
        ("closed", Err(ErrorKind::ActorGone), 2),
        ("full", Err(ErrorKind::MailboxFull), 4),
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
}
