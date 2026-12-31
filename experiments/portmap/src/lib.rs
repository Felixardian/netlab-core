//! Pure port mapping decisions. The caller executes actions in order and
//! owns the timer. Only deliver results from the current probe or lease.
//! A new probe round invalidates any outstanding work from the previous one.
//!
//! ```
//! use netlab_portmap::{step, retry_due, PortmapAction::*, PortmapEvent::*, Protocol::*};
//!
//! let (state, actions) = step(Default::default(), NetworkChanged, 0);
//! assert_eq!(actions, [Probe(Pcp)]);
//! let (state, actions) = step(state, ProbeResult { protocol: Pcp, success: false }, 1);
//! assert_eq!(actions, [Probe(NatPmp)]);
//! let (state, actions) = step(state, ProbeResult { protocol: NatPmp, success: true }, 2);
//! assert_eq!(actions, [Renew(NatPmp)]);
//! let granted = LeaseGranted { protocol: NatPmp, external_port: 8080, ttl_secs: 60 };
//! let (state, actions) = step(state, granted, 3);
//! assert_eq!(actions, [ScheduleRetry(30)]);
//! // The caller fires the timer at second 33.
//! assert_eq!(retry_due(state).1, [Renew(NatPmp)]);
//! ```

#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Port mapping protocol, in probe order.
pub enum Protocol {
    /// Port Control Protocol.
    Pcp,
    /// NAT Port Mapping Protocol.
    NatPmp,
    /// UPnP Internet Gateway Device.
    Upnp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// State machine phase.
pub enum Phase {
    #[default]
    /// No probe or lease.
    Idle,
    /// Probing protocols in order.
    Probing,
    /// Holding a lease.
    Active,
    /// Waiting before the next probe round.
    Backoff,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// Portmap decision state.
pub struct PortmapState {
    /// Current phase.
    pub phase: Phase,
    /// Active protocol and external port, when holding a lease.
    pub active: Option<(Protocol, u16)>,
    /// Last delay after exhausting all protocols. Carried across attempts
    /// until a lease is granted, so a failed retry increases the delay.
    pub backoff_secs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Input event from the caller.
pub enum PortmapEvent {
    /// Probe outcome for one protocol.
    ProbeResult {
        /// Probed protocol.
        protocol: Protocol,
        /// Whether the probe succeeded.
        success: bool,
    },
    /// A lease was granted or renewed.
    LeaseGranted {
        /// Leasing protocol.
        protocol: Protocol,
        /// Mapped external port.
        external_port: u16,
        /// Lease lifetime in seconds.
        ttl_secs: u32,
    },
    /// The active lease expired.
    LeaseExpired,
    /// A lease request or renewal failed.
    RenewFailed {
        /// Failing protocol.
        protocol: Protocol,
    },
    /// The underlay network changed.
    NetworkChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Action for the caller to execute, in order.
pub enum PortmapAction {
    /// Probe this protocol.
    Probe(Protocol),
    /// Request the first lease after a successful probe, or refresh a lease.
    /// Request or refresh a lease on this protocol.
    Renew(Protocol),
    /// Release the active mapping.
    Release,
    /// Replace the previous timer. The delay is relative, in whole seconds.
    /// Replace the timer with this relative delay in seconds.
    ScheduleRetry(u32),
}

type Transition = (PortmapState, Vec<PortmapAction>);

fn begin_probing(backoff_secs: u32) -> Transition {
    (
        PortmapState {
            phase: Phase::Probing,
            active: None,
            backoff_secs,
        },
        vec![PortmapAction::Probe(Protocol::Pcp)],
    )
}

fn try_next(state: PortmapState, protocol: Protocol) -> Transition {
    use PortmapAction::{Probe, ScheduleRetry};
    use Protocol::{NatPmp, Pcp, Upnp};

    match protocol {
        Pcp => (state, vec![Probe(NatPmp)]),
        NatPmp => (state, vec![Probe(Upnp)]),
        Upnp => {
            let delay = match state.backoff_secs {
                0..30 => 30,
                30..60 => 60,
                60..120 => 120,
                _ => 300,
            };
            (
                PortmapState {
                    phase: Phase::Backoff,
                    active: None,
                    backoff_secs: delay,
                },
                vec![ScheduleRetry(delay)],
            )
        }
    }
}

/// Decide what to do with one event. All returned delays are relative to
/// `now_secs`, so the machine never needs to add timestamps or read a clock.
/// Lease half-lives are rounded down, with a one-second floor so a zero or
/// one-second TTL cannot spin a busy renew loop.
#[must_use]
pub fn step(state: PortmapState, event: PortmapEvent, now_secs: u64) -> Transition {
    use PortmapAction::{Renew, ScheduleRetry};
    use PortmapEvent::{LeaseExpired, LeaseGranted, NetworkChanged, ProbeResult, RenewFailed};

    let _ = now_secs;
    let is_current = |protocol| state.active.is_some_and(|(current, _)| current == protocol);
    match (state.phase, event) {
        (Phase::Active, NetworkChanged) => {
            let (state, mut actions) = begin_probing(0);
            actions.insert(0, PortmapAction::Release);
            (state, actions)
        }
        (_, NetworkChanged) => begin_probing(state.backoff_secs),
        (
            Phase::Probing,
            ProbeResult {
                protocol,
                success: true,
            },
        ) => (state, vec![Renew(protocol)]),
        (
            Phase::Probing,
            ProbeResult {
                protocol,
                success: false,
            }
            | RenewFailed { protocol },
        ) => try_next(state, protocol),
        (
            Phase::Probing | Phase::Active,
            LeaseGranted {
                protocol,
                external_port,
                ttl_secs,
            },
        ) if state.phase == Phase::Probing || is_current(protocol) => (
            PortmapState {
                phase: Phase::Active,
                active: Some((protocol, external_port)),
                backoff_secs: 0,
            },
            vec![ScheduleRetry((ttl_secs / 2).max(1))],
        ),
        (Phase::Active, RenewFailed { protocol }) if is_current(protocol) => begin_probing(0),
        (Phase::Active, LeaseExpired) => begin_probing(0),
        _ => (state, Vec::new()),
    }
}

/// Fire the current `ScheduleRetry` timer once. The caller cancels stale
/// timers on network changes, lease loss, or replacement of the timer.
#[must_use]
pub fn retry_due(state: PortmapState) -> Transition {
    match (state.phase, state.active) {
        (Phase::Active, Some((protocol, _))) => (state, vec![PortmapAction::Renew(protocol)]),
        (Phase::Backoff, _) => begin_probing(state.backoff_secs),
        _ => (state, Vec::new()),
    }
}

#[cfg(test)]
mod tests;
