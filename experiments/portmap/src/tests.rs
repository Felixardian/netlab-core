use super::*;
use PortmapAction::*;
use PortmapEvent::*;
use Protocol::*;

fn probing() -> PortmapState {
    step(PortmapState::default(), NetworkChanged, 0).0
}

fn grant(protocol: Protocol, external_port: u16, ttl_secs: u32) -> PortmapEvent {
    LeaseGranted {
        protocol,
        external_port,
        ttl_secs,
    }
}

fn active() -> PortmapState {
    step(probing(), grant(Pcp, 8080, 90), 1).0
}

fn failed(protocol: Protocol) -> PortmapEvent {
    ProbeResult {
        protocol,
        success: false,
    }
}

fn exhaust(state: PortmapState, now: u64, delay: u32) -> PortmapState {
    assert_eq!(state.phase, Phase::Probing);
    assert_eq!(step(state, failed(Pcp), now), (state, vec![Probe(NatPmp)]));
    assert_eq!(step(state, failed(NatPmp), now), (state, vec![Probe(Upnp)]));
    let (state, actions) = step(state, failed(Upnp), now);
    assert_eq!(actions, [ScheduleRetry(delay)]);
    assert_eq!(
        state,
        PortmapState {
            phase: Phase::Backoff,
            active: None,
            backoff_secs: delay
        }
    );
    state
}

#[test]
fn idle_is_empty_and_ignores_unsolicited_results() {
    let state = PortmapState::default();
    assert_eq!(state.phase, Phase::Idle);
    assert_eq!(state.active, None);
    assert_eq!(state.backoff_secs, 0);
    for event in [
        LeaseExpired,
        failed(Pcp),
        grant(Pcp, 123, 60),
        RenewFailed { protocol: Pcp },
    ] {
        assert_eq!(step(state, event, 0), (state, vec![]));
    }
    assert_eq!(retry_due(state), (state, vec![]));
}

#[test]
fn network_change_starts_or_restarts_with_pcp() {
    for state in [PortmapState::default(), probing()] {
        assert_eq!(
            step(state, NetworkChanged, 1),
            (probing(), vec![Probe(Pcp)])
        );
    }
    assert_eq!(retry_due(probing()), (probing(), vec![]));
}

#[test]
fn complete_probe_rounds_back_off_and_cap_at_300() {
    let mut state = probing();
    let mut now = 0;
    for delay in [30, 60, 120, 300, 300, 300] {
        state = exhaust(state, now, delay);
        now += u64::from(delay);
        let (next, actions) = retry_due(state);
        assert_eq!(actions, [Probe(Pcp)]);
        assert_eq!(next.backoff_secs, delay);
        state = next;
    }
}

#[test]
fn network_change_can_interrupt_backoff_without_losing_progress() {
    let state = exhaust(probing(), 1, 30);
    assert_eq!(step(state, failed(Upnp), 2), (state, vec![]));
    assert_eq!(step(state, grant(Upnp, 7, 20), 2), (state, vec![]));
    let (next, actions) = step(state, NetworkChanged, 3);
    assert_eq!(actions, [Probe(Pcp)]);
    exhaust(next, 4, 60);
}

#[test]
fn success_requests_the_selected_protocol_then_renews_at_half_life() {
    let mut state = probing();
    for protocol in [Pcp, NatPmp, Upnp] {
        let event = ProbeResult {
            protocol,
            success: true,
        };
        assert_eq!(step(state, event, 5), (state, vec![Renew(protocol)]));
        let (leased, actions) = step(state, grant(protocol, 5000, 120), 6);
        assert_eq!(leased.phase, Phase::Active);
        assert_eq!(leased.active, Some((protocol, 5000)));
        assert_eq!(actions, [ScheduleRetry(60)]);
        assert_eq!(retry_due(leased), (leased, vec![Renew(protocol)]));
        state = step(state, failed(protocol), 7).0;
    }
}

#[test]
fn failed_initial_lease_attempt_advances_to_next_protocol() {
    let state = probing();
    for protocol in [Pcp, NatPmp, Upnp] {
        let after_probe = step(
            state,
            ProbeResult {
                protocol,
                success: true,
            },
            10,
        )
        .0;
        assert_eq!(
            step(after_probe, RenewFailed { protocol }, 11),
            step(state, failed(protocol), 11)
        );
    }
}

#[test]
fn active_network_change_releases_exactly_once_before_probe() {
    let (state, actions) = step(active(), NetworkChanged, 10);
    assert_eq!(actions, [Release, Probe(Pcp)]);
    assert_eq!(state, probing());
    assert_eq!(step(state, NetworkChanged, 10).1, [Probe(Pcp)]);
}

#[test]
fn expired_or_failed_lease_is_cleared_and_reprobed() {
    for event in [LeaseExpired, RenewFailed { protocol: Pcp }] {
        assert_eq!(step(active(), event, 3), (probing(), vec![Probe(Pcp)]));
    }
}

#[test]
fn stale_results_do_not_replace_or_invalidate_active_lease() {
    let state = active();
    for event in [
        failed(Pcp),
        grant(NatPmp, 22, 30),
        RenewFailed { protocol: Upnp },
    ] {
        assert_eq!(step(state, event, 8), (state, vec![]));
    }
}

#[test]
fn grant_clears_backoff_and_renewal_replaces_port_and_delay() {
    let state = retry_due(exhaust(probing(), 0, 30)).0;
    let (state, actions) = step(state, grant(Pcp, 8080, 90), 30);
    assert_eq!(state, active());
    assert_eq!(actions, [ScheduleRetry(45)]);
    let (state, actions) = step(state, grant(Pcp, 8081, 31), 75);
    assert_eq!(state.active, Some((Pcp, 8081)));
    assert_eq!(actions, [ScheduleRetry(15)]);
    exhaust(step(state, LeaseExpired, 106).0, 107, 30);
}

#[test]
fn half_life_uses_relative_integer_seconds_at_numeric_limits() {
    for (ttl, delay) in [(0, 1), (1, 1), (2, 1), (3, 1), (u32::MAX, 2_147_483_647)] {
        for port in [0, u16::MAX] {
            let (state, actions) = step(probing(), grant(Pcp, port, ttl), u64::MAX);
            assert_eq!(state.active, Some((Pcp, port)));
            assert_eq!(actions, [ScheduleRetry(delay)]);
        }
    }
}

#[test]
fn reachable_states_keep_lease_and_timer_actions_consistent() {
    // Traverse to a fixed point with one representative lease per protocol.
    let mut events = vec![NetworkChanged, LeaseExpired];
    for protocol in [Pcp, NatPmp, Upnp] {
        events.extend([
            ProbeResult {
                protocol,
                success: true,
            },
            failed(protocol),
            grant(protocol, 8080, 90),
            RenewFailed { protocol },
        ]);
    }
    let mut states = vec![PortmapState::default()];
    let mut index = 0;
    while let Some(&state) = states.get(index) {
        index += 1;
        let transitions = events
            .iter()
            .map(|&event| step(state, event, 0))
            .chain(std::iter::once(retry_due(state)));
        for (next, actions) in transitions {
            assert_eq!(next.active.is_some(), next.phase == Phase::Active);
            assert!(matches!(next.backoff_secs, 0 | 30 | 60 | 120 | 300));
            if next.phase == Phase::Active {
                assert_eq!(next.backoff_secs, 0);
            }
            for action in actions {
                match action {
                    Probe(_) => assert_eq!(next.phase, Phase::Probing),
                    Renew(_) => assert!(matches!(next.phase, Phase::Probing | Phase::Active)),
                    ScheduleRetry(delay) if next.phase == Phase::Backoff => {
                        assert_eq!(delay, next.backoff_secs);
                    }
                    ScheduleRetry(_) => assert_eq!(next.phase, Phase::Active),
                    Release => assert_eq!(state.phase, Phase::Active),
                }
            }
            if !states.contains(&next) {
                states.push(next);
            }
        }
    }
    // Idle + five probing delays + four backoffs + three active protocols.
    assert_eq!(states.len(), 13);
}
