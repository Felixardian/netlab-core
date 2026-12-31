//! Deterministic peer lifecycle. Supply event times in seconds on the same
//! monotonic timeline. This crate performs no scheduling or network activity.
//!
//! ```
//! use netlab_peer_state::{step, PeerEvent::*, Phase};
//!
//! let state = step(Default::default(), Seen { now: 1 });
//! let state = step(state, HandshakeFail { now: 2 });
//! assert_eq!(state.next_retry, Some(7));
//! let state = step(state, Tick { now: 7 });
//! assert_eq!(state.phase, Phase::Connecting);
//! let state = step(state, HandshakeOk { now: 8 });
//! assert_eq!(state.phase, Phase::Online);
//! assert_eq!(state.fail_count, 0);
//! ```

#![forbid(unsafe_code)]

const ONLINE_TIMEOUT_SECS: u64 = 180;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// Peer lifecycle phase.
pub enum Phase {
    #[default]
    /// Not seen in the netmap yet.
    Unknown,
    /// Handshake in progress.
    Connecting,
    /// Handshake succeeded and recently seen.
    Online,
    /// Unreachable or waiting to retry.
    Offline,
    /// Removed from the netmap; only a new sighting revives it.
    Removed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// Peer lifecycle state.
pub struct PeerState {
    /// Current phase.
    pub phase: Phase,
    /// Most recent sighting or successful handshake.
    pub last_seen: Option<u64>,
    /// Consecutive handshake failures.
    pub fail_count: u32,
    /// Absolute retry time. Only a failed handshake sets this deadline.
    pub next_retry: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Input event with a monotonic timestamp in seconds.
pub enum PeerEvent {
    /// Peer present in the netmap.
    Seen {
        /// Monotonic timestamp in seconds.
        now: u64,
    },
    /// Handshake succeeded.
    HandshakeOk {
        /// Monotonic timestamp in seconds.
        now: u64,
    },
    /// Handshake failed.
    HandshakeFail {
        /// Monotonic timestamp in seconds.
        now: u64,
    },
    /// Peer removed from the netmap.
    NetmapRemoved,
    /// Clock tick for timeout and retry checks.
    Tick {
        /// Monotonic timestamp in seconds.
        now: u64,
    },
}

impl PeerState {
    fn record_seen(&mut self, now: u64) {
        self.last_seen = Some(self.last_seen.map_or(now, |previous| previous.max(now)));
    }

    fn start_if_due(&mut self, now: u64) {
        if self.next_retry.is_none_or(|deadline| now >= deadline) {
            self.phase = Phase::Connecting;
            self.next_retry = None;
        }
    }
}

/// Apply a single event. Failed handshakes wait offline. A tick or sighting
/// at or after the deadline starts one attempt and consumes that deadline.
/// A peer that times out without a failure waits for its next sighting.
#[must_use]
pub fn step(mut state: PeerState, event: PeerEvent) -> PeerState {
    use PeerEvent::{HandshakeFail, HandshakeOk, NetmapRemoved, Seen, Tick};
    use Phase::{Offline, Online, Removed, Unknown};

    match event {
        NetmapRemoved => PeerState {
            phase: Removed,
            ..PeerState::default()
        },
        Seen { now } => {
            if state.phase == Removed {
                state = PeerState::default();
            }
            state.record_seen(now);
            if matches!(state.phase, Unknown | Offline) {
                state.start_if_due(now);
            }
            state
        }
        _ if state.phase == Removed => state,
        HandshakeOk { now } => {
            state.record_seen(now);
            PeerState {
                phase: Online,
                last_seen: state.last_seen,
                fail_count: 0,
                next_retry: None,
            }
        }
        HandshakeFail { now } => {
            let fail_count = state.fail_count.saturating_add(1);
            let delay = match fail_count {
                1 => 5,
                2 => 15,
                3 => 45,
                _ => 120,
            };
            PeerState {
                phase: Offline,
                fail_count,
                next_retry: Some(
                    now.max(state.last_seen.unwrap_or(now))
                        .saturating_add(delay),
                ),
                ..state
            }
        }
        Tick { now } => {
            if state.phase == Online
                && state
                    .last_seen
                    .is_some_and(|last| now.saturating_sub(last) > ONLINE_TIMEOUT_SECS)
            {
                state.phase = Offline;
            } else if state.phase == Offline && state.next_retry.is_some() {
                state.start_if_due(now);
            }
            state
        }
    }
}

#[cfg(test)]
mod tests;
