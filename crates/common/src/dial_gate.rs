//! No sleeper per connection. Admit one recovery attempt on demand after
//! backoff. The only resident records are failed destinations and their trials.
use crate::{power, CoreError};
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const LIMIT: usize = 2048;
const EXPIRE: Duration = Duration::from_secs(600);
const OPEN_AT: u8 = 3;

#[derive(Default)]
pub struct DialGate {
    salt: RandomState,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    epoch: u64,
    faults: HashMap<u64, Fault>,
    // Only idle records are evictable. A trial owns its entry until Drop.
    idle: BTreeSet<(Instant, u64)>,
}

struct Fault {
    strikes: u8,
    last: Instant,
    until: Instant,
    trial: bool,
}

fn delay(n: u8, hash: u64) -> Duration {
    let base: u64 = match n {
        0 | 1 => 1,
        2 => 2,
        3 => 30,
        4 => 60,
        5 => 120,
        6 => 240,
        _ => 300,
    };
    // Stable per key and random per engine. Jitter only extends the minimum.
    Duration::from_millis((base * 1000 + hash % (base * 250)).min(300_000))
}

#[derive(Debug)]
struct Cooling(u64);
impl std::fmt::Display for Cooling {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "outbound cooling down, retry in at least {} ms", self.0)
    }
}
impl std::error::Error for Cooling {}

pub fn suppressed(e: &CoreError) -> bool {
    matches!(e, CoreError::Io(io) if io.get_ref().is_some_and(|e| e.is::<Cooling>()))
}

impl DialGate {
    pub fn clear(&self) {
        let mut state = self.state.lock().unwrap();
        state.epoch = state.epoch.wrapping_add(1);
        state.idle.clear();
        state.faults.clear();
    }

    pub fn enter(&self, tag: &str, host: &str, port: u16) -> Result<Permit<'_>, CoreError> {
        let key = self.salt.hash_one((tag, host, port));
        self.enter_at(key, Instant::now())
    }

    fn enter_at(&self, key: u64, now: Instant) -> Result<Permit<'_>, CoreError> {
        let mut state = self.state.lock().unwrap();
        let trial = if let Some(f) = state.faults.get_mut(&key) {
            if f.trial || now < f.until {
                power::SUPPRESSED.inc();
                let ms = f.until.saturating_duration_since(now).as_millis() as u64;
                return Err(std::io::Error::other(Cooling(ms + 1)).into());
            }
            let last = f.last;
            let expired = now.saturating_duration_since(last) >= EXPIRE;
            let open = f.strikes >= OPEN_AT;
            f.trial = true;
            state.idle.remove(&(last, key));
            if expired {
                state.faults.remove(&key);
            } else if open {
                power::HALF_OPEN.inc();
            }
            !expired
        } else {
            false
        };
        Ok(Permit {
            gate: self,
            key,
            epoch: state.epoch,
            trial,
            finished: false,
        })
    }
}

pub struct Permit<'a> {
    gate: &'a DialGate,
    key: u64,
    epoch: u64,
    trial: bool,
    finished: bool,
}

enum Outcome {
    Success,
    Failure,
    Cancel,
}

impl Permit<'_> {
    pub async fn run<F: Future<Output = Result<T, CoreError>>, T>(
        mut self,
        future: F,
    ) -> Result<T, CoreError> {
        // Box: gated futures sit inside recursive DNS/dial paths; inlining
        // them overflowed test thread stacks (36 SIGABRT in CI).
        let (result, reason) = power::observe(Box::pin(future)).await;
        let outcome = match (&result, reason) {
            (Ok(_), _) => Outcome::Success,
            (Err(_), Some(_)) => Outcome::Failure,
            _ => Outcome::Cancel,
        };
        self.finish(outcome, Instant::now());
        result
    }

    fn finish(&mut self, outcome: Outcome, now: Instant) {
        self.finished = true;
        if !self.trial && !matches!(outcome, Outcome::Failure) {
            return;
        }
        let mut state = self.gate.state.lock().unwrap();
        if state.epoch != self.epoch {
            return;
        }
        let key = self.key;
        let old = if self.trial {
            let Some(old) = state.faults.remove(&key) else {
                return;
            };
            if matches!(outcome, Outcome::Success) {
                if old.strikes >= OPEN_AT {
                    power::RECOVER.inc();
                }
                return;
            }
            old.strikes
        } else {
            // Concurrent requests admitted while healthy are a single failure
            // wave. Late successes must not clear an active trial.
            if state.faults.contains_key(&key) {
                return;
            }
            if state.faults.len() >= LIMIT {
                power::EVICTED.inc();
                let Some((_, victim)) = state.idle.pop_first() else {
                    return;
                };
                state.faults.remove(&victim);
            }
            0
        };
        // Cancellation owns no evidence of a new failure. Re-arm the old
        // cooldown so a cancelled half-open probe cannot spin or wedge it.
        let strikes = old.saturating_add(u8::from(matches!(outcome, Outcome::Failure)));
        if strikes >= OPEN_AT && matches!(outcome, Outcome::Failure) {
            power::OPEN.inc();
        }
        state.faults.insert(
            key,
            Fault {
                strikes,
                last: now,
                until: now + delay(strikes, key),
                trial: false,
            },
        );
        state.idle.insert((now, key));
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if self.trial && !self.finished {
            self.finish(Outcome::Cancel, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_open_single_half_open_and_recovery() {
        let gate = DialGate::default();
        let mut now = Instant::now();
        for (i, secs) in [1, 2, 30, 60, 120, 240, 300, 300].into_iter().enumerate() {
            let mut p = gate.enter_at(0, now).unwrap();
            if i > 0 {
                assert!(gate.enter_at(0, now).is_err());
            }
            p.finish(Outcome::Failure, now);
            assert!(suppressed(&gate.enter_at(0, now).err().unwrap()));
            now += Duration::from_secs(secs);
            assert!(gate.enter_at(0, now - Duration::from_nanos(1)).is_err());
            assert!(gate.enter_at(1, now).is_ok());
        }
        let mut trial = gate.enter_at(0, now).unwrap();
        assert!(gate.enter_at(0, now + EXPIRE).is_err());
        trial.finish(Outcome::Success, now);
        assert!(gate.enter_at(0, now).is_ok());
        assert!(gate.state.lock().unwrap().faults.is_empty());
    }

    #[test]
    fn concurrent_wave_does_not_multiply_or_cancel_a_fault() {
        let gate = DialGate::default();
        let now = Instant::now();
        let mut permits: Vec<_> = (0..200).map(|_| gate.enter_at(0, now).unwrap()).collect();
        for (i, p) in permits.iter_mut().enumerate() {
            p.finish(
                if i % 2 == 0 {
                    Outcome::Failure
                } else {
                    Outcome::Success
                },
                now,
            );
        }
        assert_eq!(gate.state.lock().unwrap().faults[&0].strikes, 1);
        let mut stale = gate.enter_at(0, now + Duration::from_secs(1)).unwrap();
        gate.clear();
        stale.finish(Outcome::Failure, now);
        assert!(gate.enter_at(0, now).is_ok());
    }

    #[test]
    fn drop_rearms_and_old_entries_expire() {
        let gate = DialGate::default();
        let now = Instant::now();
        gate.enter_at(0, now).unwrap().finish(Outcome::Failure, now);
        drop(gate.enter_at(0, now + Duration::from_secs(1)).unwrap());
        assert!(gate.enter_at(0, now).is_err());
        assert!(!gate.enter_at(0, Instant::now() + EXPIRE).unwrap().trial);
        assert!(gate.state.lock().unwrap().idle.is_empty());
    }

    #[test]
    fn eviction_never_revokes_an_active_trial() {
        let gate = DialGate::default();
        let now = Instant::now();
        gate.enter_at(0, now).unwrap().finish(Outcome::Failure, now);
        let _trial = gate.enter_at(0, now + Duration::from_secs(1)).unwrap();
        for n in 1..=LIMIT as u64 * 2 {
            gate.enter_at(n, now).unwrap().finish(Outcome::Failure, now);
        }
        let s = gate.state.lock().unwrap();
        assert_eq!(s.faults.len(), LIMIT);
        assert_eq!(s.idle.len(), LIMIT - 1);
        assert!(s.faults[&0].trial);
    }

    #[tokio::test]
    async fn no_string_matching_or_cross_leaf_poisoning() {
        let gate = DialGate::default();
        let p = gate.enter("a", "one.invalid", 443).unwrap();
        let result: Result<(), _> = p
            .run(async {
                let (_, why) = power::observe(async {
                    power::tls_failed(true);
                })
                .await;
                assert_eq!(why, Some(power::Failure::Tls));
                power::dial_failed(&std::io::ErrorKind::Interrupted.into());
                Err(crate::msg("tls: handshake timeout"))
            })
            .await;
        assert!(result.is_err());
        let p = gate.enter("a", "one.invalid", 443).unwrap();
        let result: Result<(), _> = p
            .run(async {
                power::dial_failed(&std::io::ErrorKind::ConnectionRefused.into());
                Err(crate::msg("wrapped failure"))
            })
            .await;
        assert!(result.is_err());
        assert!(gate.enter("a", "one.invalid", 443).is_err());
        assert!(gate.enter("b", "one.invalid", 443).is_ok());
        assert!(gate.enter("a", "two.invalid", 443).is_ok());
        assert!(gate.enter("a", "one.invalid", 80).is_ok());
    }
}
