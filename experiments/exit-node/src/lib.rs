//! Pure exit-node selection and switching-decision logic.
//!
//! This module has no network, device-registration, or platform dependencies.
//! It consumes caller-provided candidate metadata and returns the current
//! logical decision.

use std::collections::BTreeMap;

/// One candidate peer that may offer exit-node service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExitCandidate {
    /// Stable peer identifier used by [`ExitMode::Specific`] and the result.
    pub peer_id: String,
    /// Human-readable peer name retained as candidate metadata.
    pub name: String,
    /// Whether the peer is currently online.
    pub online: bool,
    /// Whether the peer advertises exit-node service.
    pub offers_exit: bool,
    /// Optional measured latency in milliseconds.
    pub latency_ms: Option<u32>,
    /// Tags associated with the peer.
    pub tags: Vec<String>,
}

/// User's exit-node selection mode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExitMode {
    /// Do not use an exit node.
    Off,
    /// Use the peer with this stable identifier.
    Specific(String),
    /// Select the best currently available exit candidate.
    Auto,
}

/// Configuration for exit-node selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExitConfig {
    /// Requested selection mode.
    pub mode: ExitMode,
    /// Whether LAN access should remain enabled while an exit node is active.
    pub allow_lan_access: bool,
}

/// Why a particular exit-node decision was made.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExitReason {
    /// Exit-node mode is disabled.
    Disabled,
    /// A requested specific peer is online and offers exit service.
    UserSelected,
    /// Auto mode selected or retained its best candidate.
    AutoBest,
    /// The specifically requested peer is offline.
    SelectedOffline,
    /// The specifically requested peer is online but does not offer exit
    /// service.
    SelectedNotOffering,
    /// Auto mode has no usable candidate, or Specific named no known peer.
    NoCandidate,
}

/// The active exit node and the reason for the decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExitDecision {
    /// Stable peer identifier of the active exit node, if any.
    pub active: Option<String>,
    /// Explanation for the active value.
    pub reason: ExitReason,
    /// LAN access state after applying the active-node constraint.
    pub lan_access: bool,
}

/// Decide which exit node should be active.
///
/// Duplicate peer IDs are reduced before selection. An online duplicate wins
/// over an offline duplicate. If duplicates have the same online state, the
/// first occurrence wins to keep the input order meaningful.
///
/// Auto mode ranks online candidates that offer exit service by measured
/// latency, putting missing latency after measured values, then by
/// lexicographic `peer_id`. An existing usable `current` candidate is retained
/// when its measured latency is no more than 20% above the best measured
/// latency. When both latencies are missing, retaining `current` avoids an
/// unnecessary switch.
pub fn decide(
    candidates: &[ExitCandidate],
    config: &ExitConfig,
    current: Option<&str>,
) -> ExitDecision {
    if matches!(config.mode, ExitMode::Off) {
        return disabled_decision();
    }

    let candidates = deduplicate(candidates);
    let decision = match &config.mode {
        ExitMode::Off => unreachable!("Off is handled before candidate processing"),
        ExitMode::Specific(peer_id) => decide_specific(&candidates, peer_id),
        ExitMode::Auto => decide_auto(&candidates, current),
    };

    ExitDecision {
        lan_access: decision.active.is_some() && config.allow_lan_access,
        ..decision
    }
}

fn disabled_decision() -> ExitDecision {
    ExitDecision {
        active: None,
        reason: ExitReason::Disabled,
        lan_access: false,
    }
}

fn deduplicate(candidates: &[ExitCandidate]) -> BTreeMap<&str, &ExitCandidate> {
    let mut unique = BTreeMap::new();
    for candidate in candidates {
        match unique.get(candidate.peer_id.as_str()) {
            None => {
                unique.insert(candidate.peer_id.as_str(), candidate);
            }
            Some(existing) if !existing.online && candidate.online => {
                unique.insert(candidate.peer_id.as_str(), candidate);
            }
            Some(_) => {}
        }
    }
    unique
}

fn decide_specific(candidates: &BTreeMap<&str, &ExitCandidate>, peer_id: &str) -> ExitDecision {
    let Some(candidate) = candidates.get(peer_id).copied() else {
        return no_candidate_decision();
    };

    if !candidate.online {
        return ExitDecision {
            active: None,
            reason: ExitReason::SelectedOffline,
            lan_access: false,
        };
    }
    if !candidate.offers_exit {
        return ExitDecision {
            active: None,
            reason: ExitReason::SelectedNotOffering,
            lan_access: false,
        };
    }

    active_decision(candidate.peer_id.clone(), ExitReason::UserSelected)
}

fn decide_auto(candidates: &BTreeMap<&str, &ExitCandidate>, current: Option<&str>) -> ExitDecision {
    let mut available: Vec<&ExitCandidate> = candidates
        .values()
        .copied()
        .filter(|candidate| candidate.online && candidate.offers_exit)
        .collect();
    available.sort_by(|left, right| compare_candidates(left, right));

    let Some(best) = available.first().copied() else {
        return no_candidate_decision();
    };

    if let Some(current) = current.and_then(|peer_id| candidates.get(peer_id).copied())
        && current.online
        && current.offers_exit
        && should_retain_current(current, best)
    {
        return active_decision(current.peer_id.clone(), ExitReason::AutoBest);
    }

    active_decision(best.peer_id.clone(), ExitReason::AutoBest)
}

fn compare_candidates(left: &ExitCandidate, right: &ExitCandidate) -> std::cmp::Ordering {
    match (left.latency_ms, right.latency_ms) {
        (Some(left_latency), Some(right_latency)) => left_latency
            .cmp(&right_latency)
            .then_with(|| left.peer_id.cmp(&right.peer_id)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => left.peer_id.cmp(&right.peer_id),
    }
}

fn should_retain_current(current: &ExitCandidate, best: &ExitCandidate) -> bool {
    match (current.latency_ms, best.latency_ms) {
        (Some(current), Some(best)) => u64::from(current) * 100 <= u64::from(best) * 120,
        (None, None) => true,
        (None, Some(_)) => false,
        (Some(_), None) => true,
    }
}

fn active_decision(peer_id: String, reason: ExitReason) -> ExitDecision {
    ExitDecision {
        active: Some(peer_id),
        reason,
        lan_access: false,
    }
}

fn no_candidate_decision() -> ExitDecision {
    ExitDecision {
        active: None,
        reason: ExitReason::NoCandidate,
        lan_access: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(
        peer_id: &str,
        online: bool,
        offers_exit: bool,
        latency_ms: Option<u32>,
    ) -> ExitCandidate {
        ExitCandidate {
            peer_id: peer_id.to_owned(),
            name: format!("{peer_id}-name"),
            online,
            offers_exit,
            latency_ms,
            tags: vec!["tag:synthetic".to_owned()],
        }
    }

    fn config(mode: ExitMode, allow_lan_access: bool) -> ExitConfig {
        ExitConfig {
            mode,
            allow_lan_access,
        }
    }

    #[test]
    fn off_always_disables_exit_and_lan_access() {
        let decision = decide(
            &[candidate("peer-a", true, true, Some(10))],
            &config(ExitMode::Off, true),
            Some("peer-a"),
        );

        assert_eq!(
            decision,
            ExitDecision {
                active: None,
                reason: ExitReason::Disabled,
                lan_access: false,
            }
        );
    }

    #[test]
    fn specific_online_offering_peer_is_selected_and_lan_is_forwarded() {
        let decision = decide(
            &[candidate("peer-a", true, true, Some(10))],
            &config(ExitMode::Specific("peer-a".to_owned()), true),
            None,
        );

        assert_eq!(decision.active, Some("peer-a".to_owned()));
        assert_eq!(decision.reason, ExitReason::UserSelected);
        assert!(decision.lan_access);
    }

    #[test]
    fn specific_offline_peer_does_not_auto_switch() {
        let decision = decide(
            &[
                candidate("selected", false, true, Some(5)),
                candidate("other", true, true, Some(10)),
            ],
            &config(ExitMode::Specific("selected".to_owned()), true),
            Some("other"),
        );

        assert_eq!(decision.active, None);
        assert_eq!(decision.reason, ExitReason::SelectedOffline);
        assert!(!decision.lan_access);
    }

    #[test]
    fn specific_online_peer_that_does_not_offer_exit_is_rejected() {
        let decision = decide(
            &[candidate("peer-a", true, false, Some(10))],
            &config(ExitMode::Specific("peer-a".to_owned()), true),
            None,
        );

        assert_eq!(decision.active, None);
        assert_eq!(decision.reason, ExitReason::SelectedNotOffering);
        assert!(!decision.lan_access);
    }

    #[test]
    fn auto_selects_lowest_latency_then_peer_id_and_places_missing_latency_last() {
        let decision = decide(
            &[
                candidate("zeta", true, true, Some(20)),
                candidate("alpha", true, true, Some(20)),
                candidate("slow", true, true, Some(30)),
                candidate("unknown", true, true, None),
                candidate("offline", false, true, Some(1)),
                candidate("not-exit", true, false, Some(1)),
            ],
            &config(ExitMode::Auto, false),
            None,
        );

        assert_eq!(decision.active, Some("alpha".to_owned()));
        assert_eq!(decision.reason, ExitReason::AutoBest);
        assert!(!decision.lan_access);
    }

    #[test]
    fn auto_debounce_retains_current_within_twenty_percent_and_switches_beyond_it() {
        let candidates = [
            candidate("best", true, true, Some(100)),
            candidate("current", true, true, Some(120)),
        ];
        let cfg = config(ExitMode::Auto, false);

        let retained = decide(&candidates, &cfg, Some("current"));
        assert_eq!(retained.active, Some("current".to_owned()));
        assert_eq!(retained.reason, ExitReason::AutoBest);

        let candidates = [
            candidate("best", true, true, Some(100)),
            candidate("current", true, true, Some(121)),
        ];
        let switched = decide(&candidates, &cfg, Some("current"));
        assert_eq!(switched.active, Some("best".to_owned()));
        assert_eq!(switched.reason, ExitReason::AutoBest);
    }

    #[test]
    fn active_none_forces_lan_access_off() {
        let decision = decide(&[], &config(ExitMode::Auto, true), None);

        assert_eq!(decision.reason, ExitReason::NoCandidate);
        assert!(!decision.lan_access);
    }

    #[test]
    fn duplicate_peer_id_prefers_online_copy_before_auto_selection() {
        let decision = decide(
            &[
                candidate("peer-a", false, true, Some(1)),
                candidate("peer-a", true, true, Some(50)),
                candidate("peer-b", true, true, Some(60)),
            ],
            &config(ExitMode::Auto, false),
            None,
        );

        assert_eq!(decision.active, Some("peer-a".to_owned()));
    }

    #[test]
    fn specific_unknown_peer_returns_no_candidate() {
        let decision = decide(
            &[candidate("known", true, true, Some(10))],
            &config(ExitMode::Specific("missing".to_owned()), true),
            None,
        );

        assert_eq!(
            decision,
            ExitDecision {
                active: None,
                reason: ExitReason::NoCandidate,
                lan_access: false,
            }
        );
    }

    #[test]
    fn auto_with_only_missing_latencies_can_retain_current() {
        let decision = decide(
            &[
                candidate("alpha", true, true, None),
                candidate("beta", true, true, None),
            ],
            &config(ExitMode::Auto, false),
            Some("beta"),
        );

        assert_eq!(decision.active, Some("beta".to_owned()));
        assert_eq!(decision.reason, ExitReason::AutoBest);
    }

    #[test]
    fn auto_zero_latency_best_replaces_positive_current() {
        let decision = decide(
            &[
                candidate("best", true, true, Some(0)),
                candidate("current", true, true, Some(1)),
            ],
            &config(ExitMode::Auto, false),
            Some("current"),
        );
        assert_eq!(decision.active, Some("best".to_owned()));

        let retained = decide(
            &[
                candidate("best", true, true, Some(0)),
                candidate("current", true, true, Some(0)),
            ],
            &config(ExitMode::Auto, false),
            Some("current"),
        );
        assert_eq!(retained.active, Some("current".to_owned()));
    }

    #[test]
    fn auto_debounce_small_latencies_use_exact_integer_ratio() {
        // 7 vs 6 is within 20% (700 <= 720): retain.
        let retained = decide(
            &[
                candidate("best", true, true, Some(6)),
                candidate("current", true, true, Some(7)),
            ],
            &config(ExitMode::Auto, false),
            Some("current"),
        );
        assert_eq!(retained.active, Some("current".to_owned()));

        // 4 vs 3 is over 20% (400 > 360): switch, no rounding slack.
        let switched = decide(
            &[
                candidate("best", true, true, Some(3)),
                candidate("current", true, true, Some(4)),
            ],
            &config(ExitMode::Auto, false),
            Some("current"),
        );
        assert_eq!(switched.active, Some("best".to_owned()));
    }

    #[test]
    fn auto_current_not_among_candidates_selects_best() {
        let decision = decide(
            &[candidate("peer-a", true, true, Some(10))],
            &config(ExitMode::Auto, false),
            Some("gone"),
        );
        assert_eq!(decision.active, Some("peer-a".to_owned()));
        assert_eq!(decision.reason, ExitReason::AutoBest);
    }

    #[test]
    fn specific_duplicate_online_copy_is_authoritative() {
        // Online copy does not offer exit, offline copy does: the online
        // copy wins dedup, so the decision is SelectedNotOffering.
        let decision = decide(
            &[
                candidate("peer-a", false, true, Some(5)),
                candidate("peer-a", true, false, Some(5)),
            ],
            &config(ExitMode::Specific("peer-a".to_owned()), true),
            None,
        );
        assert_eq!(decision.active, None);
        assert_eq!(decision.reason, ExitReason::SelectedNotOffering);
        assert!(!decision.lan_access);
    }
}
