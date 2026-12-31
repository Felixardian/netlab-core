use super::*;
use PeerEvent::*;
use Phase::*;

fn connecting(now: u64) -> PeerState {
    step(PeerState::default(), Seen { now })
}

fn online(now: u64) -> PeerState {
    step(connecting(now), HandshakeOk { now })
}

#[test]
fn unknown_has_no_data_and_tick_is_inert() {
    let state = PeerState::default();
    assert_eq!(
        state,
        PeerState {
            phase: Unknown,
            last_seen: None,
            fail_count: 0,
            next_retry: None
        }
    );
    assert_eq!(step(state, Tick { now: u64::MAX }), state);
}

#[test]
fn first_and_repeated_sightings_connect_without_scheduling() {
    let state = connecting(0);
    assert_eq!(
        state,
        PeerState {
            phase: Connecting,
            last_seen: Some(0),
            ..PeerState::default()
        }
    );
    let state = step(state, Seen { now: 8 });
    assert_eq!(state, connecting(8));
    assert_eq!(step(state, Tick { now: 999 }), state);
}

#[test]
fn handshake_success_works_even_without_a_prior_sighting() {
    assert_eq!(
        step(PeerState::default(), HandshakeOk { now: 4 }),
        online(4)
    );
    let state = step(connecting(1), HandshakeOk { now: 4 });
    assert_eq!(state.phase, Online);
    assert_eq!(state.last_seen, Some(4));
    assert_eq!(state.next_retry, None);
}

#[test]
fn every_backoff_interval_is_relative_to_failure_and_caps_at_120() {
    let mut state = connecting(0);
    let mut now = 2;
    for (index, delay) in [5, 15, 45, 120, 120, 120].into_iter().enumerate() {
        state = step(state, HandshakeFail { now });
        let due = now + delay;
        assert_eq!(state.phase, Offline);
        assert_eq!(state.last_seen, Some(0));
        assert_eq!(state.fail_count as usize, index + 1);
        assert_eq!(state.next_retry, Some(due));
        assert_eq!(step(state, Tick { now: due - 1 }), state);
        state = step(state, Tick { now: due });
        assert_eq!(state.phase, Connecting);
        assert_eq!(state.fail_count as usize, index + 1);
        assert_eq!(state.next_retry, None);
        assert_eq!(step(state, Tick { now: due }), state);
        now = due + 2;
    }
}

#[test]
fn successive_failures_replace_the_deadline_until_success() {
    let state = step(online(1), HandshakeFail { now: 2 });
    let state = step(state, HandshakeFail { now: 3 });
    assert_eq!(state.fail_count, 2);
    assert_eq!(state.next_retry, Some(18));
    assert_eq!(step(state, Tick { now: 7 }), state);
    let state = step(state, HandshakeOk { now: 8 });
    assert_eq!(state, online(8));
    assert_eq!(step(state, Tick { now: 18 }), state);
    let state = step(state, HandshakeFail { now: 19 });
    assert_eq!(state.fail_count, 1);
    assert_eq!(state.next_retry, Some(24));
}

#[test]
fn sightings_cannot_bypass_a_pending_backoff() {
    let state = step(connecting(0), HandshakeFail { now: 1 });
    let early = step(state, Seen { now: 5 });
    assert_eq!(
        early,
        PeerState {
            last_seen: Some(5),
            ..state
        }
    );
    for now in [6, 9] {
        let due = step(early, Seen { now });
        assert_eq!(due.phase, Connecting);
        assert_eq!(due.last_seen, Some(now));
        assert_eq!(due.fail_count, 1);
        assert_eq!(due.next_retry, None);
    }
}

#[test]
fn online_times_out_strictly_after_180_seconds() {
    let state = online(10);
    assert_eq!(step(state, Tick { now: 190 }), state);
    let offline = step(state, Tick { now: 191 });
    assert_eq!(
        offline,
        PeerState {
            phase: Offline,
            ..state
        }
    );
    assert_eq!(step(offline, Tick { now: 500 }), offline);
    assert_eq!(step(offline, Seen { now: 501 }), connecting(501));
}

#[test]
fn seen_keeps_online_and_moves_the_timeout_window() {
    let state = step(online(0), Seen { now: 175 });
    assert_eq!(state, online(175));
    assert_eq!(step(state, Tick { now: 355 }), state);
    assert_eq!(step(state, Tick { now: 356 }).phase, Offline);
}

#[test]
fn removal_from_any_phase_cancels_retries_and_ignores_late_events() {
    let failed = step(connecting(1), HandshakeFail { now: 2 });
    let removed = PeerState {
        phase: Removed,
        ..PeerState::default()
    };
    for state in [
        PeerState::default(),
        connecting(1),
        online(1),
        failed,
        removed,
    ] {
        assert_eq!(step(state, NetmapRemoved), removed);
    }
    for event in [
        Tick { now: 7 },
        Tick { now: u64::MAX },
        HandshakeOk { now: 9 },
        HandshakeFail { now: 10 },
    ] {
        assert_eq!(step(removed, event), removed);
    }
}

#[test]
fn seen_readmits_removed_peer_with_fresh_retry_history() {
    let state = step(online(1), HandshakeFail { now: 2 });
    let state = step(state, HandshakeFail { now: 3 });
    let state = step(state, NetmapRemoved);
    let state = step(state, Seen { now: 4 });
    assert_eq!(state, connecting(4));
    let state = step(state, HandshakeFail { now: 5 });
    assert_eq!(state.next_retry, Some(10));
    assert_eq!(state.fail_count, 1);
}

#[test]
fn stale_ticks_and_sightings_cannot_move_last_seen_backwards() {
    let state = online(500);
    assert_eq!(step(state, Tick { now: 0 }), state);
    assert_eq!(step(state, Seen { now: 10 }), state);
    assert_eq!(step(state, HandshakeOk { now: 10 }), state);
}

#[test]
fn counters_and_timestamps_saturate_without_wrapping() {
    let state = PeerState {
        fail_count: u32::MAX,
        ..connecting(1)
    };
    let failed = step(state, HandshakeFail { now: u64::MAX - 1 });
    assert_eq!(failed.fail_count, u32::MAX);
    assert_eq!(failed.next_retry, Some(u64::MAX));
    assert_eq!(step(failed, Tick { now: u64::MAX - 1 }), failed);
    assert_eq!(step(failed, Tick { now: u64::MAX }).phase, Connecting);
    assert_eq!(
        step(online(u64::MAX - 180), Tick { now: u64::MAX }).phase,
        Online
    );
    assert_eq!(step(online(0), Tick { now: u64::MAX }).phase, Offline);
}

#[test]
fn six_event_traces_preserve_removal_and_retry_invariants() {
    fn visit(state: PeerState, times: &[u64]) {
        let Some((&now, rest)) = times.split_first() else {
            return;
        };
        for event in [
            Seen { now },
            HandshakeOk { now },
            HandshakeFail { now },
            NetmapRemoved,
            Tick { now },
        ] {
            let next = step(state, event);
            if state.phase == Removed && !matches!(event, Seen { .. }) {
                assert_eq!(next, state);
            }
            if next.next_retry.is_some() {
                assert_eq!(next.phase, Offline);
                assert!(next.fail_count > 0);
            }
            match next.phase {
                Online => {
                    assert!(next.last_seen.is_some());
                    assert_eq!(next.fail_count, 0);
                }
                Unknown | Removed => {
                    assert_eq!(next.last_seen, None);
                    assert_eq!(next.fail_count, 0);
                }
                Connecting | Offline => {}
            }
            visit(next, rest);
        }
    }
    // All 5^6 event choices at fixed times spanning short retries and timeout.
    visit(PeerState::default(), &[0, 5, 20, 65, 185, 366]);
}

#[test]
fn failure_with_backwards_clock_does_not_schedule_retry_in_the_past() {
    let state = step(PeerState::default(), Seen { now: 100 });
    let state = step(state, HandshakeFail { now: 10 });
    assert_eq!(state.next_retry, Some(105));
}
