//! Single-flight gate for *shareable session establishment*
//! (mux / AnyTLS session pools), with bounded failure backoff.
//!
//! This is an explicit deviation from official sing-box, which
//! dials a fresh session per concurrent caller when its pool is
//! empty: the wire protocol, route selection and error values
//! are unchanged, only the number of simultaneous establishment
//! attempts (and, after repeated failures, their rate) differs.
//! It must never wrap an independent TCP connection or a
//! per-target stream open: callers share only the established
//! session object and still open their own streams on it, so a
//! per-target refusal is neither merged nor counted here.
//!
//! Semantics:
//! - Concurrent callers coalesce into one establishment attempt
//!   (the leader); followers receive the leader's session or
//!   the leader's error (message and io kind preserved).
//! - If the leader future is cancelled before completing, a
//!   follower takes over with its own establishment closure
//!   instead of inheriting the leader's cancellation.
//! - After `FAILURE_THRESHOLD` consecutive establishment
//!   failures, further attempts wait out a cooldown that
//!   doubles per failure, capped at `MAX_BACKOFF`. The wait is
//!   the whole circuit breaker: no synthetic error is invented,
//!   every caller still performs (or shares) a real attempt
//!   afterwards and sees the real result, so recovery is
//!   detected by the first post-cooldown dial. Any success
//!   (establishment, or a pooled session proving live via
//!   [`SessionDialGate::record_success`]) resets the count and
//!   wakes cooldown waiters immediately.

use crate::CoreError;
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

/// Consecutive establishment failures before cooldowns start.
/// Below this, dials behave exactly like official (immediate).
const FAILURE_THRESHOLD: u32 = 3;
/// First cooldown; doubles per further consecutive failure.
const BASE_BACKOFF: Duration = Duration::from_millis(250);
/// Cooldown cap, well under the 15s dial/probe budgets so the
/// wait alone cannot turn a real error into a timeout error.
const MAX_BACKOFF: Duration = Duration::from_secs(2);

enum Outcome<T> {
    Done(Result<T, CoreError>),
    /// Leader was cancelled/panicked before publishing; a
    /// follower should retry as the new leader.
    Abandoned,
}

struct State<T> {
    inflight: Option<(u64, watch::Receiver<Option<Outcome<T>>>)>,
    next_generation: u64,
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
}

pub struct SessionDialGate<T> {
    state: Mutex<State<T>>,
    /// Wakes cooldown waiters when a success resets the breaker.
    wake: Notify,
    failure_threshold: u32,
    base_backoff: Duration,
    max_backoff: Duration,
}

impl<T> SessionDialGate<T> {
    pub fn new() -> Self {
        Self::with_params(FAILURE_THRESHOLD, BASE_BACKOFF, MAX_BACKOFF)
    }

    fn with_params(failure_threshold: u32, base_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            state: Mutex::new(State {
                inflight: None,
                next_generation: 0,
                consecutive_failures: 0,
                cooldown_until: None,
            }),
            wake: Notify::new(),
            failure_threshold: failure_threshold.max(1),
            base_backoff,
            max_backoff,
        }
    }

    fn backoff(&self, failures_past_threshold: u32) -> Duration {
        let mut delay = self.base_backoff;
        for _ in 0..failures_past_threshold.min(32) {
            delay = delay.saturating_mul(2);
            if delay >= self.max_backoff {
                return self.max_backoff;
            }
        }
        delay.min(self.max_backoff)
    }

    /// A pooled session proved live (stream opened on it):
    /// reset the breaker and wake cooldown waiters, since the
    /// node is demonstrably reachable again.
    pub fn record_success(&self) {
        {
            let mut state = self.state.lock().unwrap();
            state.consecutive_failures = 0;
            state.cooldown_until = None;
        }
        self.wake.notify_waiters();
    }

    fn record_outcome(&self, success: bool) {
        let mut state = self.state.lock().unwrap();
        if success {
            state.consecutive_failures = 0;
            state.cooldown_until = None;
        } else {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            if state.consecutive_failures >= self.failure_threshold {
                let delay = self.backoff(state.consecutive_failures - self.failure_threshold);
                state.cooldown_until = Some(Instant::now() + delay);
            }
        }
    }
}

impl<T: Clone> SessionDialGate<T> {
    /// Run `make` as the single in-flight establishment, or
    /// share the in-flight one. Returns the session and
    /// whether this caller was the leader that created it
    /// (pool owners use this to re-evaluate pooling rules
    /// instead of blindly taking a follower session).
    /// `make` is dropped uncalled for followers, so it must
    /// be side-effect free until invoked.
    pub async fn run<F, Fut>(&self, make: F) -> Result<(T, bool), CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, CoreError>>,
    {
        let mut make = Some(make);
        loop {
            // Register wake interest before checking state so a
            // concurrent record_success cannot be missed.
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            enum Act<T> {
                Lead(u64, watch::Sender<Option<Outcome<T>>>),
                Follow(watch::Receiver<Option<Outcome<T>>>),
                Wait(Duration),
            }
            let act = {
                let mut state = self.state.lock().unwrap();
                if let Some((_, receiver)) = &state.inflight {
                    Act::Follow(receiver.clone())
                } else if let Some(until) = state.cooldown_until {
                    match until.checked_duration_since(Instant::now()) {
                        Some(remaining) if !remaining.is_zero() => Act::Wait(remaining),
                        _ => {
                            state.cooldown_until = None;
                            let (sender, receiver) = watch::channel(None);
                            state.next_generation += 1;
                            let generation = state.next_generation;
                            state.inflight = Some((generation, receiver));
                            Act::Lead(generation, sender)
                        }
                    }
                } else {
                    let (sender, receiver) = watch::channel(None);
                    state.next_generation += 1;
                    let generation = state.next_generation;
                    state.inflight = Some((generation, receiver));
                    Act::Lead(generation, sender)
                }
            };

            match act {
                Act::Wait(remaining) => {
                    tokio::select! {
                        _ = tokio::time::sleep(remaining) => {}
                        _ = &mut notified => {}
                    }
                }
                Act::Follow(mut receiver) => {
                    loop {
                        if receiver.borrow().is_some() {
                            break;
                        }
                        if receiver.changed().await.is_err() {
                            break;
                        }
                    }
                    let outcome = receiver.borrow();
                    match &*outcome {
                        Some(Outcome::Done(Ok(value))) => return Ok((value.clone(), false)),
                        Some(Outcome::Done(Err(error))) => return Err(clone_error(error)),
                        // Leader abandoned (cancelled/panicked):
                        // loop and take over with our own closure.
                        _ => {}
                    }
                }
                Act::Lead(generation, sender) => {
                    let mut guard = LeaderGuard {
                        gate: self,
                        generation,
                        sender: Some(sender),
                        completed: false,
                    };
                    let result = make.take().expect("leader closure present")().await;
                    return guard.complete(result);
                }
            }
        }
    }
}

impl<T> Default for SessionDialGate<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Publishes `Abandoned` on drop (leader cancelled or panicked)
/// so followers elect a replacement instead of hanging.
struct LeaderGuard<'a, T> {
    gate: &'a SessionDialGate<T>,
    generation: u64,
    sender: Option<watch::Sender<Option<Outcome<T>>>>,
    completed: bool,
}

impl<T: Clone> LeaderGuard<'_, T> {
    fn complete(&mut self, result: Result<T, CoreError>) -> Result<(T, bool), CoreError> {
        self.gate.record_outcome(result.is_ok());
        // Publish before clearing inflight: arrivals in between
        // join this completed flight instead of starting a
        // duplicate establishment.
        if let Some(sender) = self.sender.take() {
            let shared = match &result {
                Ok(value) => Ok(value.clone()),
                Err(error) => Err(clone_error(error)),
            };
            let _ = sender.send(Some(Outcome::Done(shared)));
        }
        self.clear_inflight();
        self.completed = true;
        if result.is_ok() {
            self.gate.wake.notify_waiters();
        }
        result.map(|value| (value, true))
    }
}

impl<T> LeaderGuard<'_, T> {
    fn clear_inflight(&self) {
        let mut state = self.gate.state.lock().unwrap();
        if state
            .inflight
            .as_ref()
            .is_some_and(|(generation, _)| *generation == self.generation)
        {
            state.inflight = None;
        }
    }
}

impl<T> Drop for LeaderGuard<'_, T> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.clear_inflight();
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(Some(Outcome::Abandoned));
        }
    }
}

/// CoreError is not Clone (io::Error); preserve the message
/// and, for io errors, the kind, so followers observe the
/// same error classification as the leader.
fn clone_error(error: &CoreError) -> CoreError {
    match error {
        CoreError::Msg(text) => CoreError::Msg(text.clone()),
        CoreError::Io(io) => CoreError::Io(std::io::Error::new(io.kind(), io.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn test_gate<T>() -> SessionDialGate<T> {
        SessionDialGate::with_params(2, Duration::from_millis(80), Duration::from_millis(160))
    }

    #[tokio::test]
    async fn concurrent_callers_coalesce_into_one_establishment() {
        let gate = Arc::new(test_gate::<Arc<AtomicUsize>>());
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let gate = gate.clone();
            let attempts = attempts.clone();
            tasks.push(tokio::spawn(async move {
                gate.run(move || async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok(Arc::new(AtomicUsize::new(7)))
                })
                .await
            }));
        }
        let mut leaders = 0;
        let mut sessions = Vec::new();
        for task in tasks {
            let (session, leader) = task.await.unwrap().unwrap();
            leaders += usize::from(leader);
            sessions.push(session);
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "one establishment");
        assert_eq!(leaders, 1, "exactly one leader");
        assert!(
            sessions.iter().all(|s| Arc::ptr_eq(s, &sessions[0])),
            "followers share the leader session"
        );
    }

    #[tokio::test]
    async fn concurrent_failure_is_shared_with_error_kind() {
        let gate = Arc::new(test_gate::<Arc<()>>());
        let attempts = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let gate = gate.clone();
            let attempts = attempts.clone();
            tasks.push(tokio::spawn(async move {
                gate.run(move || async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Err(CoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "connection refused (os error 111)",
                    )))
                })
                .await
            }));
        }
        for task in tasks {
            match task.await.unwrap() {
                Err(CoreError::Io(io)) => {
                    assert_eq!(io.kind(), std::io::ErrorKind::ConnectionRefused);
                    assert!(io.to_string().contains("connection refused"), "{io}");
                }
                other => panic!("expected shared io error, got {other:?}"),
            }
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancelled_leader_is_replaced_by_follower() {
        let gate = Arc::new(test_gate::<Arc<()>>());
        let started = Arc::new(AtomicUsize::new(0));
        let leader = {
            let gate = gate.clone();
            let started = started.clone();
            tokio::spawn(async move {
                gate.run(move || async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(Arc::new(()))
                })
                .await
            })
        };
        while started.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let follower_attempts = Arc::new(AtomicUsize::new(0));
        let follower = {
            let gate = gate.clone();
            let follower_attempts = follower_attempts.clone();
            tokio::spawn(async move {
                gate.run(move || async move {
                    follower_attempts.fetch_add(1, Ordering::SeqCst);
                    Ok(Arc::new(()))
                })
                .await
            })
        };
        // Let the follower join the flight, then cancel leader.
        tokio::time::sleep(Duration::from_millis(50)).await;
        leader.abort();
        let (_, leader_flag) = tokio::time::timeout(Duration::from_secs(2), follower)
            .await
            .expect("follower must not hang on cancelled leader")
            .unwrap()
            .unwrap();
        assert!(leader_flag, "follower took over as leader");
        assert_eq!(follower_attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn breaker_waits_bounded_then_real_attempt_and_success_resets() {
        let gate = test_gate::<Arc<()>>();
        // Threshold is 2: first two failures are immediate.
        for _ in 0..2 {
            let start = Instant::now();
            let result = gate
                .run(|| async { Err::<Arc<()>, _>(crate::msg("refused")) })
                .await;
            assert!(result.is_err());
            assert!(start.elapsed() < Duration::from_millis(80));
        }
        // Third attempt waits out the cooldown, then really
        // runs (and here succeeds, resetting the breaker).
        let start = Instant::now();
        gate.run(|| async { Ok(Arc::new(())) }).await.unwrap();
        assert!(
            start.elapsed() >= Duration::from_millis(70),
            "cooldown wait missing: {:?}",
            start.elapsed()
        );
        // Success reset: next attempt is immediate again.
        let start = Instant::now();
        gate.run(|| async { Ok(Arc::new(())) }).await.unwrap();
        assert!(start.elapsed() < Duration::from_millis(80));
    }

    #[tokio::test]
    async fn success_before_threshold_resets_failure_count() {
        let gate = test_gate::<Arc<()>>();
        let _ = gate
            .run(|| async { Err::<Arc<()>, _>(crate::msg("refused")) })
            .await;
        gate.run(|| async { Ok(Arc::new(())) }).await.unwrap();
        let _ = gate
            .run(|| async { Err::<Arc<()>, _>(crate::msg("refused")) })
            .await;
        // Only one consecutive failure since the success: no wait.
        let start = Instant::now();
        gate.run(|| async { Ok(Arc::new(())) }).await.unwrap();
        assert!(start.elapsed() < Duration::from_millis(80));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let gate = test_gate::<Arc<()>>();
        assert_eq!(gate.backoff(0), Duration::from_millis(80));
        assert_eq!(gate.backoff(1), Duration::from_millis(160));
        assert_eq!(gate.backoff(2), Duration::from_millis(160));
        assert_eq!(gate.backoff(100), Duration::from_millis(160));
    }
}
