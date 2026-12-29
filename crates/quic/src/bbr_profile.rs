//! BBR sender with sing-quic `congestion_meta2` profiles
//! (hysteria2 `bbr_profile`: standard / conservative /
//! aggressive). Quinn's BBR exposes only initial_window, so
//! the profile gains need our own controller: max delivery
//! rate + min RTT estimation, startup at the profile high
//! gain, drain, probe-bandwidth gain cycling, periodic
//! probe-RTT, and loss response scaled by the profile
//! bytes-lost multiplier. This is a BBRv1-style sender
//! parameterized by the meta2 profile values, not a port
//! of the quiche BBRv2 state machine; the profile ordering
//! (conservative < standard < aggressive in startup gain,
//! cwnd gain and startup rounds) matches upstream.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BbrProfile {
    pub name: &'static str,
    high_gain: f64,
    high_cwnd_gain: f64,
    cwnd_gain: f64,
    num_startup_rtts: u32,
    drain_to_target: bool,
    detect_overshooting: bool,
    bytes_lost_multiplier: u64,
    ack_aggregation_startup: bool,
    overestimate_avoidance: bool,
}

pub const PROFILE_CONSERVATIVE: BbrProfile = BbrProfile {
    name: "conservative",
    high_gain: 2.25,
    high_cwnd_gain: 1.75,
    cwnd_gain: 1.75,
    num_startup_rtts: 2,
    drain_to_target: true,
    detect_overshooting: true,
    bytes_lost_multiplier: 1,
    ack_aggregation_startup: false,
    overestimate_avoidance: true,
};

pub const PROFILE_STANDARD: BbrProfile = BbrProfile {
    name: "standard",
    // congestion_meta2 defaultHighGain 2.885,
    // derivedHighCWNDGain 2.0, cwnd gain constant 2.0.
    high_gain: 2.885,
    high_cwnd_gain: 2.0,
    cwnd_gain: 2.0,
    num_startup_rtts: 3,
    drain_to_target: false,
    detect_overshooting: false,
    bytes_lost_multiplier: 2,
    ack_aggregation_startup: false,
    overestimate_avoidance: false,
};

pub const PROFILE_AGGRESSIVE: BbrProfile = BbrProfile {
    name: "aggressive",
    high_gain: 3.0,
    high_cwnd_gain: 2.25,
    cwnd_gain: 2.5,
    num_startup_rtts: 4,
    drain_to_target: false,
    detect_overshooting: false,
    bytes_lost_multiplier: 2,
    ack_aggregation_startup: true,
    overestimate_avoidance: false,
};

pub fn parse_profile(name: &str) -> Option<BbrProfile> {
    match name {
        "conservative" => Some(PROFILE_CONSERVATIVE),
        "standard" => Some(PROFILE_STANDARD),
        "aggressive" => Some(PROFILE_AGGRESSIVE),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct BbrProfileConfig {
    pub profile: BbrProfile,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Clone)]
struct BbrProfileSender {
    profile: BbrProfile,
    mtu: u16,
    mode: Mode,
    /// Max delivery-rate estimate, bytes/sec.
    bw: f64,
    bw_samples: VecDeque<(Instant, f64)>,
    min_rtt: Duration,
    min_rtt_stamp: Instant,
    /// Startup growth tracking.
    startup_bw: f64,
    startup_rounds_without_growth: u32,
    round_start: Instant,
    cycle_index: usize,
    cycle_start: Instant,
    probe_rtt_until: Option<Instant>,
    last_ack: Option<Instant>,
    acked_since_sample: u64,
    /// Loss-driven inflight cap (bytes), decays back up.
    inflight_cap: u64,
    app_limited: bool,
}

const PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

impl BbrProfileSender {
    fn new(profile: BbrProfile, mtu: u16, now: Instant) -> Self {
        Self {
            profile,
            mtu,
            mode: Mode::Startup,
            bw: 0.0,
            bw_samples: VecDeque::new(),
            min_rtt: Duration::from_millis(100),
            min_rtt_stamp: now,
            startup_bw: 0.0,
            startup_rounds_without_growth: 0,
            round_start: now,
            cycle_index: 0,
            cycle_start: now,
            probe_rtt_until: None,
            last_ack: None,
            acked_since_sample: 0,
            inflight_cap: u64::MAX,
            app_limited: false,
        }
    }

    fn bdp(&self) -> f64 {
        self.bw * self.min_rtt.as_secs_f64()
    }

    fn pacing_gain(&self) -> f64 {
        match self.mode {
            Mode::Startup => self.profile.high_gain,
            Mode::Drain => 1.0 / self.profile.high_gain,
            Mode::ProbeBw => PROBE_BW_GAINS[self.cycle_index % PROBE_BW_GAINS.len()],
            Mode::ProbeRtt => 1.0,
        }
    }

    fn cwnd_gain(&self) -> f64 {
        match self.mode {
            Mode::Startup | Mode::Drain => self.profile.high_cwnd_gain,
            _ => self.profile.cwnd_gain,
        }
    }

    fn window_bytes(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return u64::from(self.mtu) * 4;
        }
        if self.bw <= 0.0 {
            return u64::from(self.mtu) * 10;
        }
        let mut window = self.cwnd_gain() * self.bdp();
        if self.profile.ack_aggregation_startup && self.mode == Mode::Startup {
            // Aggressive profile tolerates ACK aggregation
            // bursts during startup with extra headroom.
            window *= 1.25;
        }
        (window as u64)
            .min(self.inflight_cap)
            .max(u64::from(self.mtu) * 4)
    }

    fn pacing_bps(&self) -> Option<u64> {
        if self.bw <= 0.0 {
            return None;
        }
        Some((self.pacing_gain() * self.bw * 8.0) as u64)
    }

    fn on_ack_sample(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        // sing-quic congestion_meta2/bbr_sender.go maybeUpdateMinRtt:
        // the first sample starts the clock. Preserve expiry across the
        // timestamp refresh, otherwise ProbeBw can never see it.
        let expired = self.last_ack.is_some()
            && now.duration_since(self.min_rtt_stamp) > Duration::from_secs(10);
        if self.last_ack.is_none() || rtt < self.min_rtt || expired {
            self.min_rtt = rtt;
            self.min_rtt_stamp = now;
        }
        self.acked_since_sample += bytes;
        if let Some(last) = self.last_ack {
            let dt = now.duration_since(last);
            if dt >= Duration::from_millis(1) {
                let rate = self.acked_since_sample as f64 / dt.as_secs_f64();
                self.acked_since_sample = 0;
                self.last_ack = Some(now);
                // Keep the same time window and app-limited filter. A newer
                // equal or larger sample outlives every smaller one behind it.
                // The maximum is now O(1), even on long-lived connections.
                if !self.app_limited || rate > self.bw {
                    while self.bw_samples.back().is_some_and(|&(_, v)| v <= rate) {
                        self.bw_samples.pop_back();
                    }
                    self.bw_samples.push_back((now, rate));
                }
                let horizon = (self.min_rtt * 10).max(Duration::from_secs(1));
                while self
                    .bw_samples
                    .front()
                    .is_some_and(|&(stamp, _)| now.duration_since(stamp) > horizon)
                {
                    self.bw_samples.pop_front();
                }
                self.bw = self.bw_samples.front().map_or(0.0, |&(_, v)| v);
            }
        } else {
            self.last_ack = Some(now);
        }
        // Inflight cap from loss recovers toward infinity.
        if self.inflight_cap != u64::MAX {
            self.inflight_cap = self.inflight_cap.saturating_add(bytes / 2);
            if self.inflight_cap > (self.cwnd_gain() * self.bdp() * 2.0) as u64 {
                self.inflight_cap = u64::MAX;
            }
        }
        self.advance_mode(now, expired);
    }

    fn advance_mode(&mut self, now: Instant, min_rtt_expired: bool) {
        match self.mode {
            Mode::Startup => {
                if now.duration_since(self.round_start) >= self.min_rtt {
                    self.round_start = now;
                    if self.bw >= self.startup_bw * 1.25 {
                        self.startup_bw = self.bw;
                        self.startup_rounds_without_growth = 0;
                    } else {
                        self.startup_rounds_without_growth += 1;
                        if self.startup_rounds_without_growth >= self.profile.num_startup_rtts {
                            self.mode = if self.profile.drain_to_target {
                                Mode::Drain
                            } else {
                                Mode::ProbeBw
                            };
                            self.cycle_start = now;
                            self.cycle_index = 0;
                        }
                    }
                }
            }
            Mode::Drain => {
                // Drain until inflight target is one BDP; the
                // window formula already targets high_cwnd_gain
                // BDP, so drain for one min-RTT at low gain.
                if now.duration_since(self.cycle_start) >= self.min_rtt {
                    self.mode = Mode::ProbeBw;
                    self.cycle_start = now;
                    self.cycle_index = 0;
                }
            }
            Mode::ProbeBw => {
                if min_rtt_expired {
                    self.mode = Mode::ProbeRtt;
                    self.probe_rtt_until = Some(now + Duration::from_millis(200));
                } else if now.duration_since(self.cycle_start) >= self.min_rtt {
                    self.cycle_start = now;
                    self.cycle_index = (self.cycle_index + 1) % PROBE_BW_GAINS.len();
                }
            }
            Mode::ProbeRtt => {
                if self.probe_rtt_until.is_some_and(|until| now >= until) {
                    self.probe_rtt_until = None;
                    self.min_rtt_stamp = now;
                    self.mode = Mode::ProbeBw;
                    self.cycle_start = now;
                }
            }
        }
    }
}

impl quinn::congestion::ControllerFactory for BbrProfileConfig {
    fn build(
        self: Arc<Self>,
        now: Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        Box::new(BbrProfileSender::new(self.profile, current_mtu, now))
    }
}

impl quinn::congestion::Controller for BbrProfileSender {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.app_limited = app_limited;
        self.on_ack_sample(now, bytes, rtt.get());
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes == 0 {
            return;
        }
        // meta2 bytesLostMultiplier: conservative reacts to
        // loss at 1x, standard/aggressive at 2x.
        let reduction = lost_bytes.saturating_mul(self.profile.bytes_lost_multiplier);
        let window = self.window_bytes();
        self.inflight_cap = window
            .saturating_sub(reduction)
            .max(u64::from(self.mtu) * 4);
        if self.mode == Mode::Startup && self.profile.detect_overshooting {
            // Conservative profile leaves startup on loss
            // (overshoot detection) instead of probing on.
            self.mode = Mode::Drain;
            self.cycle_start = now;
        }
        if self.profile.overestimate_avoidance {
            // Trim the bandwidth estimate so a lossy path is
            // not overestimated between samples.
            self.bw *= 0.9;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        self.window_bytes()
    }

    fn metrics(&self) -> quinn::congestion::ControllerMetrics {
        let mut metrics = quinn::congestion::ControllerMetrics::default();
        metrics.congestion_window = self.window_bytes();
        metrics.pacing_rate = self.pacing_bps();
        metrics
    }

    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        u64::from(self.mtu) * 10
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::congestion::Controller;

    fn sender(profile: BbrProfile) -> BbrProfileSender {
        BbrProfileSender::new(profile, 1200, Instant::now())
    }

    #[test]
    fn first_rtt_starts_expiry_and_later_probes_still_run() {
        let mut s = sender(PROFILE_STANDARD);
        // Even a delayed first sample above the initial estimate is fresh.
        let first = s.min_rtt_stamp + Duration::from_secs(11);
        let rtt = Duration::from_millis(150);
        s.on_ack_sample(first, 1200, rtt);
        assert_eq!(s.min_rtt, rtt);
        assert_eq!(s.min_rtt_stamp, first);
        assert_eq!(s.mode, Mode::Startup);

        s.mode = Mode::ProbeBw;
        let better = first + Duration::from_secs(1);
        let rtt = Duration::from_millis(50);
        s.on_ack_sample(better, 1200, rtt);
        let deadline = better + Duration::from_secs(10);
        s.on_ack_sample(deadline, 1200, rtt);
        assert_eq!(s.mode, Mode::ProbeBw);

        let probe = deadline + Duration::from_millis(1);
        s.on_ack_sample(probe, 1200, rtt);
        assert_eq!(s.mode, Mode::ProbeRtt);
        assert_eq!(s.window(), 4 * 1200);
        s.on_ack_sample(probe + Duration::from_millis(199), 1200, rtt);
        assert_eq!(s.mode, Mode::ProbeRtt);
        let exit = probe + Duration::from_millis(200);
        s.on_ack_sample(exit, 1200, rtt);
        assert_eq!(s.mode, Mode::ProbeBw);
        assert_eq!(s.min_rtt_stamp, exit);
        assert!(s.probe_rtt_until.is_none());
    }

    #[test]
    fn delivery_max_matches_full_scan_through_expiry_and_idle() {
        let mut s = sender(PROFILE_STANDARD);
        let mut now = s.min_rtt_stamp;
        let rtt = Duration::from_millis(10);
        s.on_ack_sample(now, 0, rtt);
        let mut samples = Vec::new();
        let mut best = 0.0;
        for i in 0..3000 {
            let dt = if i == 2100 {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(1)
            };
            now += dt;
            let bytes = if i < 1200 { 1200 } else { (i % 37 + 1) * 1200 };
            let rate = bytes as f64 / dt.as_secs_f64();
            s.app_limited = i % 3 == 0;
            if !s.app_limited || rate > best {
                samples.push((now, rate));
            }
            samples.retain(|(t, _)| now.duration_since(*t) <= Duration::from_secs(1));
            best = samples.iter().map(|&(_, v)| v).fold(0.0, f64::max);
            s.on_ack_sample(now, bytes, rtt);
            assert_eq!(s.bw, best, "sample {i}");
            if i < 1200 {
                assert_eq!(s.bw_samples.len(), 1);
            }
        }
    }

    #[test]
    fn profile_gains_are_ordered() {
        const {
            assert!(PROFILE_CONSERVATIVE.high_gain < PROFILE_STANDARD.high_gain);
            assert!(PROFILE_STANDARD.high_gain < PROFILE_AGGRESSIVE.high_gain);
            assert!(PROFILE_CONSERVATIVE.cwnd_gain < PROFILE_STANDARD.cwnd_gain);
            assert!(PROFILE_STANDARD.cwnd_gain < PROFILE_AGGRESSIVE.cwnd_gain);
        }
        assert_eq!(parse_profile("bogus"), None);
    }

    #[test]
    fn window_and_pacing_follow_profile() {
        let now = Instant::now();
        let mut windows = Vec::new();
        for profile in [PROFILE_CONSERVATIVE, PROFILE_STANDARD, PROFILE_AGGRESSIVE] {
            let mut s = sender(profile);
            // 10 MB/s delivery, 50ms min RTT -> BDP 500KB.
            s.bw = 10_000_000.0;
            s.min_rtt = Duration::from_millis(50);
            s.min_rtt_stamp = now;
            windows.push(s.window_bytes());
            let pacing = s.pacing_bps().unwrap();
            assert!(pacing > 80_000_000, "startup pacing {pacing}");
        }
        assert!(
            windows[0] < windows[1] && windows[1] < windows[2],
            "{windows:?}"
        );
    }

    #[test]
    fn loss_reduces_cap_by_multiplier_and_conservative_exits_startup() {
        let now = Instant::now();
        let mut conservative = sender(PROFILE_CONSERVATIVE);
        conservative.bw = 10_000_000.0;
        conservative.min_rtt = Duration::from_millis(50);
        let before = conservative.window_bytes();
        conservative.on_congestion_event(now, now, false, 10_000);
        // Cap drops by 1x lost; overestimate avoidance also
        // trims bw by 10%, which binds first here.
        assert_eq!(conservative.window_bytes(), (before as f64 * 0.9) as u64);
        assert_eq!(conservative.mode, Mode::Drain);

        let mut standard = sender(PROFILE_STANDARD);
        standard.bw = 10_000_000.0;
        standard.min_rtt = Duration::from_millis(50);
        let before = standard.window_bytes();
        standard.on_congestion_event(now, now, false, 10_000);
        assert_eq!(standard.window_bytes(), before - 20_000);
        assert_eq!(standard.mode, Mode::Startup);
    }
}
