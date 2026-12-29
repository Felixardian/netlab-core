//! Split from `tcp_engine.rs` (layout batch 5, pure move).

#[allow(unused_imports)]
use super::*;

#[derive(Default)]
pub(crate) struct Congestion {
    pub(crate) kind: CongestionControl,
    pub(crate) cwnd: f64,     // bytes
    pub(crate) ssthresh: f64, // bytes
    // CUBIC (RFC 8312): W(t) = C(t-K)^3 + Wmax, C=0.4, beta=0.7.
    pub(crate) cubic_wmax: f64,
    pub(crate) cubic_epoch_ms: u64,
    pub(crate) cubic_k_ms: f64,
    pub(crate) cubic_last_cwnd: f64,
    // BBR (draft-ietf-ccwg-bbr): bw max-filter + min-RTT,
    // startup / drain / probe-bw gain cycle, pacing.
    pub(crate) bbr_bw: f64, // bytes per ms
    pub(crate) bbr_bw_samples: VecDeque<(u64, f64)>,
    pub(crate) bbr_min_rtt_ms: f64,
    pub(crate) bbr_min_rtt_stamp_ms: u64,
    pub(crate) bbr_full_bw: f64,
    pub(crate) bbr_full_rounds: u32,
    pub(crate) bbr_mode: u8, // 0 startup, 1 drain, 2 probe-bw, 3 probe-rtt
    pub(crate) bbr_cycle_idx: usize,
    pub(crate) bbr_cycle_stamp_ms: u64,
    pub(crate) bbr_probe_rtt_until_ms: u64,
    pub(crate) pacing_tokens: f64,
    pub(crate) pacing_last_us: u64,
}

pub(crate) const BBR_GAIN_CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

/// Per-flow cap on BBR bandwidth samples. The time-window
/// prune alone does not bound the list: an ACK flood
/// inside one window (10x min-RTT, at least 100 ms) pushes
/// one sample per ACK. 1024 samples still cover the max
/// filter densely; older ones trim (counted).
pub(crate) const MAX_BBR_BW_SAMPLES: usize = 1024;

/// Reno/CUBIC pacing headroom over `cwnd / srtt`. Pacing
/// at exactly cwnd/srtt makes the token bucket the
/// bottleneck whenever the srtt estimate is stale or ACKs
/// arrive compressed: tokens refill slower than the ACK
/// clock opens cwnd room, so flight sits below cwnd and
/// throughput caps under the window the peer already
/// granted. 1.2x (the low end of the usual 1.2-2x range,
/// cf. BBR's 1.25 probe gain) keeps pacing a burst
/// smoother while cwnd remains the flight bound; the
/// burst cap is held at cwnd/2 so the headroom does not
/// turn into a larger initial burst.
pub(crate) const PACING_GAIN: f64 = 1.2;

impl Congestion {
    pub(crate) fn new(kind: CongestionControl, mss: usize) -> Self {
        Congestion {
            kind,
            cwnd: (INITIAL_WINDOW_SEGMENTS * mss as u64) as f64,
            ssthresh: f64::INFINITY,
            bbr_min_rtt_ms: f64::INFINITY,
            // Initial window is unpaced.
            pacing_tokens: (INITIAL_WINDOW_SEGMENTS * mss as u64) as f64,
            ..Default::default()
        }
    }
    pub(crate) fn clamp(&mut self, mss: usize) {
        let max = MAX_CONGESTION_BYTES as f64;
        self.cwnd = self.cwnd.clamp(mss as f64, max);
    }
    /// ACK-clock update. `app_limited` is cwnd validation
    /// (RFC 7661): the sender did not have a full cwnd in
    /// flight and had nothing more to send (or was
    /// receiver-window limited), so this ACK proves
    /// nothing about bottleneck capacity. Growing cwnd on
    /// such ACKs (the previous behaviour) inflates the
    /// window of every trickle flow until its next burst
    /// dumps an unvalidated cwnd into the path; BBR
    /// likewise must not take a bandwidth sample from a
    /// flight the application, not the network, sized.
    pub(crate) fn on_ack(
        &mut self,
        acked: usize,
        mss: usize,
        now_ms: u64,
        delivered_rate: Option<f64>,
        rtt_ms: Option<f64>,
        app_limited: bool,
    ) -> u64 {
        // BBR samples trimmed at the cap by this ACK.
        let mut trimmed = 0u64;
        // App-limited ACKs still refresh RTT/BBR state
        // below, but contribute no cwnd growth.
        let acked = if app_limited { 0.0 } else { acked as f64 };
        let mss_f = mss as f64;
        match self.kind {
            CongestionControl::Reno => {
                if self.cwnd < self.ssthresh {
                    self.cwnd += acked; // slow start
                } else {
                    self.cwnd += mss_f * acked / self.cwnd; // AIMD
                }
            }
            CongestionControl::Cubic => {
                if self.cwnd < self.ssthresh {
                    self.cwnd += acked;
                    self.cubic_epoch_ms = 0;
                } else {
                    if self.cubic_epoch_ms == 0 {
                        self.cubic_epoch_ms = now_ms;
                        if self.cwnd < self.cubic_wmax {
                            self.cubic_k_ms =
                                ((self.cubic_wmax - self.cwnd) / mss_f / 0.4).cbrt() * 1000.0;
                        } else {
                            self.cubic_k_ms = 0.0;
                            self.cubic_wmax = self.cwnd;
                        }
                        self.cubic_last_cwnd = self.cwnd;
                    }
                    let t = (now_ms.saturating_sub(self.cubic_epoch_ms)) as f64 / 1000.0;
                    let k = self.cubic_k_ms / 1000.0;
                    let target =
                        (0.4 * (t - k).powi(3) * mss_f + self.cubic_wmax).max(self.cubic_last_cwnd);
                    // Reno-friendly region + cubic growth, per ACK.
                    let reno_target = self.cubic_last_cwnd + (3.0 * 0.3 / (2.0 - 0.3)) * acked;
                    let target = target.max(reno_target.min(self.cubic_wmax.max(self.cwnd)));
                    if target > self.cwnd {
                        self.cwnd += acked * (target - self.cwnd) / self.cwnd;
                    }
                    self.cubic_last_cwnd = self.cwnd;
                }
            }
            CongestionControl::Bbr => {
                if let Some(rate) = delivered_rate.filter(|_| !app_limited) {
                    if rate > 0.0 {
                        // Same-millisecond ACKs coalesce to
                        // the max rate; the list is also
                        // hard-capped (oldest trim, counted).
                        match self.bbr_bw_samples.back_mut() {
                            Some((stamp, last)) if *stamp == now_ms => {
                                *last = last.max(rate);
                            }
                            _ => self.bbr_bw_samples.push_back((now_ms, rate)),
                        }
                        while self.bbr_bw_samples.len() > MAX_BBR_BW_SAMPLES {
                            self.bbr_bw_samples.pop_front();
                            trimmed += 1;
                        }
                    }
                }
                if let Some(rtt) = rtt_ms {
                    if rtt < self.bbr_min_rtt_ms
                        || now_ms.saturating_sub(self.bbr_min_rtt_stamp_ms) > 10_000
                    {
                        self.bbr_min_rtt_ms = rtt;
                        self.bbr_min_rtt_stamp_ms = now_ms;
                    }
                }
                // Max filter over ~10 RTTs (bounded sample list).
                let window = (self.bbr_min_rtt_ms.max(1.0) * 10.0) as u64;
                while let Some(&(stamp, _)) = self.bbr_bw_samples.front() {
                    if now_ms.saturating_sub(stamp) > window.max(100) {
                        self.bbr_bw_samples.pop_front();
                    } else {
                        break;
                    }
                }
                self.bbr_bw = self
                    .bbr_bw_samples
                    .iter()
                    .map(|&(_, rate)| rate)
                    .fold(0.0, f64::max);
                if self.bbr_bw > 0.0 && self.bbr_min_rtt_ms.is_finite() {
                    let bdp = self.bbr_bw * self.bbr_min_rtt_ms;
                    match self.bbr_mode {
                        0 => {
                            // Startup: gain 2.885 pacing, 2 cwnd;
                            // exit when bw plateaus (<25% growth).
                            if self.bbr_bw >= self.bbr_full_bw * 1.25 {
                                self.bbr_full_bw = self.bbr_bw;
                                self.bbr_full_rounds = 0;
                            } else if app_limited {
                                // No new sample: a plateau
                                // verdict needs ACK-clocked
                                // rounds, not idle ones.
                            } else {
                                self.bbr_full_rounds += 1;
                                if self.bbr_full_rounds >= 3 {
                                    self.bbr_mode = 1;
                                }
                            }
                            self.cwnd = (2.0 * bdp).max(self.cwnd + acked);
                        }
                        1 => {
                            self.cwnd = (2.0 * bdp).max(mss_f * 4.0);
                            if self.cwnd <= bdp * 1.1 {
                                self.bbr_mode = 2;
                                self.bbr_cycle_stamp_ms = now_ms;
                            }
                        }
                        3 => {
                            self.cwnd = mss_f * 4.0;
                            if now_ms >= self.bbr_probe_rtt_until_ms {
                                self.bbr_mode = 2;
                                self.bbr_cycle_stamp_ms = now_ms;
                            }
                        }
                        _ => {
                            if now_ms.saturating_sub(self.bbr_min_rtt_stamp_ms) > 10_000 {
                                self.bbr_mode = 3;
                                self.bbr_probe_rtt_until_ms = now_ms + 200;
                            }
                            if now_ms.saturating_sub(self.bbr_cycle_stamp_ms)
                                >= self.bbr_min_rtt_ms.max(1.0) as u64
                            {
                                self.bbr_cycle_idx = (self.bbr_cycle_idx + 1) % 8;
                                self.bbr_cycle_stamp_ms = now_ms;
                            }
                            self.cwnd = 2.0 * bdp;
                        }
                    }
                } else if self.cwnd < self.ssthresh {
                    self.cwnd += acked;
                }
            }
        }
        self.clamp(mss);
        trimmed
    }
    pub(crate) fn pacing_gain(&self) -> f64 {
        match (self.kind, self.bbr_mode) {
            (CongestionControl::Bbr, 0) => 2.885,
            (CongestionControl::Bbr, 1) => 1.0 / 2.885,
            (CongestionControl::Bbr, 2) => BBR_GAIN_CYCLE[self.bbr_cycle_idx],
            _ => 1.0,
        }
    }
    /// Idle restart (RFC 5681 section 4.1, Linux
    /// tcp_cwnd_restart): after an idle period longer than
    /// the RTO with nothing in flight, the path may have
    /// changed, so cwnd is cut to max(IW, cwnd/2) and the
    /// pacing bucket to one initial window instead of
    /// letting the first write burst a stale cwnd (the
    /// bucket refilled to its burst cap while idle).
    /// ssthresh is kept, so slow start can re-probe up to
    /// the previously validated window.
    pub(crate) fn on_idle_restart(&mut self, mss: usize, now_ms: u64) {
        let iw = (INITIAL_WINDOW_SEGMENTS * mss as u64) as f64;
        self.cwnd = self.cwnd.min(iw.max(self.cwnd / 2.0));
        self.pacing_tokens = self.pacing_tokens.min(iw);
        self.pacing_last_us = now_ms.saturating_mul(1000);
        self.clamp(mss);
    }
    /// Loss / ECN response. `timeout` collapses cwnd to 1 MSS.
    pub(crate) fn on_loss(&mut self, mss: usize, timeout: bool) {
        let beta = match self.kind {
            CongestionControl::Cubic => 0.7,
            _ => 0.5,
        };
        if self.kind == CongestionControl::Cubic {
            // Fast convergence.
            if self.cwnd < self.cubic_wmax {
                self.cubic_wmax = self.cwnd * (1.0 + beta) / 2.0;
            } else {
                self.cubic_wmax = self.cwnd;
            }
            self.cubic_epoch_ms = 0;
        }
        self.ssthresh = (self.cwnd * beta).max(2.0 * mss as f64);
        self.cwnd = if timeout { mss as f64 } else { self.ssthresh };
        self.clamp(mss);
    }
}
