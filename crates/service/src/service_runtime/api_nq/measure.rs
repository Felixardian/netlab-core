//! Split from `api_nq.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

pub(crate) fn nq_mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.iter().sum::<f64>() / values.len() as f64
}

pub(crate) fn nq_std_dev(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mean = nq_mean(values);
    (values
        .iter()
        .map(|value| (value - mean) * (value - mean))
        .sum::<f64>()
        / values.len() as f64)
        .sqrt()
}

pub(crate) fn nq_upper_trim(values: &[f64], trim_percent: usize) -> Vec<f64> {
    if values.is_empty() {
        return Vec::new();
    }
    let mut trimmed = values.to_vec();
    trimmed.sort_by(|a, b| a.total_cmp(b));
    if trim_percent == 0 {
        return trimmed;
    }
    let trim_count = (trimmed.len() as f64 * trim_percent as f64 / 100.0).floor() as usize;
    if trim_count == 0 || trim_count >= trimmed.len() {
        return trimmed;
    }
    trimmed.truncate(trimmed.len() - trim_count);
    trimmed
}

pub(crate) fn nq_upper_trimmed_mean(values: &[f64], trim_percent: usize) -> f64 {
    let trimmed = nq_upper_trim(values, trim_percent);
    if trimmed.is_empty() {
        return 0.0;
    }
    nq_mean(&trimmed)
}

/// stabilityTracker: moving averages over the last
/// `window` instantaneous values; stable when the moving
/// averages' stddev is within tolerance of the current
/// average.
#[derive(Debug, Clone)]
pub(crate) struct NqStabilityTracker {
    pub(crate) window: usize,
    pub(crate) std_dev_tolerance_pct: f64,
    pub(crate) instantaneous: Vec<f64>,
    pub(crate) moving_averages: Vec<f64>,
}

impl NqStabilityTracker {
    pub(crate) fn new() -> Self {
        Self {
            window: NQ_SETTINGS.moving_avg_distance,
            std_dev_tolerance_pct: NQ_SETTINGS.std_dev_tolerance_pct,
            instantaneous: Vec::new(),
            moving_averages: Vec::new(),
        }
    }

    pub(crate) fn add(&mut self, value: f64) -> bool {
        if value <= 0.0 || value.is_nan() || value.is_infinite() {
            return false;
        }
        self.instantaneous.push(value);
        if self.instantaneous.len() > self.window {
            self.instantaneous
                .drain(..self.instantaneous.len() - self.window);
        }
        self.moving_averages.push(nq_mean(&self.instantaneous));
        if self.moving_averages.len() > self.window {
            self.moving_averages
                .drain(..self.moving_averages.len() - self.window);
        }
        self.stable()
    }

    pub(crate) fn ready(&self) -> bool {
        self.moving_averages.len() >= self.window
    }

    pub(crate) fn stable(&self) -> bool {
        if self.moving_averages.len() < self.window {
            return false;
        }
        let current = *self.moving_averages.last().unwrap();
        if current <= 0.0 {
            return false;
        }
        nq_std_dev(&self.moving_averages) <= current * (self.std_dev_tolerance_pct / 100.0)
    }

    /// Accuracy: High stable, Medium ready, else Low.
    pub(crate) fn accuracy(&self) -> i32 {
        if self.stable() {
            2
        } else if self.ready() {
            1
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NqProbeRound {
    pub(crate) interval: i64,
    pub(crate) tcp: Duration,
    pub(crate) tls: Duration,
    pub(crate) http_first: Duration,
    pub(crate) http_loaded: Duration,
}

impl NqProbeRound {
    /// responsivenessLatency: mean of the foreign
    /// components and the loaded HTTP time, averaged.
    pub(crate) fn responsiveness_latency(&self) -> f64 {
        let mut foreign = Vec::new();
        for component in [self.tcp, self.tls, self.http_first] {
            if !component.is_zero() {
                foreign.push(component.as_secs_f64() * 1000.0);
            }
        }
        if foreign.is_empty() || self.http_loaded.is_zero() {
            return 0.0;
        }
        (nq_mean(&foreign) + self.http_loaded.as_secs_f64() * 1000.0) / 2.0
    }
}

/// calculateRPM: upper-trimmed component means, foreign
/// and loaded RPM averaged.
pub(crate) fn nq_calculate_rpm(rounds: &[NqProbeRound]) -> i32 {
    if rounds.is_empty() {
        return 0;
    }
    let samples = |pick: fn(&NqProbeRound) -> Duration| -> Vec<f64> {
        rounds
            .iter()
            .map(pick)
            .filter(|value| !value.is_zero())
            .map(|value| value.as_secs_f64() * 1000.0)
            .collect()
    };
    let http_loaded = nq_upper_trimmed_mean(
        &samples(|round| round.http_loaded),
        NQ_SETTINGS.trim_percent,
    );
    if http_loaded <= 0.0 {
        return 0;
    }
    let mut foreign_components = Vec::new();
    for component in [
        samples(|round| round.tcp),
        samples(|round| round.tls),
        samples(|round| round.http_first),
    ] {
        let mean = nq_upper_trimmed_mean(&component, NQ_SETTINGS.trim_percent);
        if mean > 0.0 {
            foreign_components.push(mean);
        }
    }
    if foreign_components.is_empty() {
        return 0;
    }
    let foreign_rpm = 60000.0 / nq_mean(&foreign_components);
    let loaded_rpm = 60000.0 / http_loaded;
    ((foreign_rpm + loaded_rpm) / 2.0).round() as i32
}

pub(crate) fn nq_tls_round_trips(version: Option<rustls::ProtocolVersion>) -> u32 {
    match version {
        Some(rustls::ProtocolVersion::TLSv1_2)
        | Some(rustls::ProtocolVersion::TLSv1_1)
        | Some(rustls::ProtocolVersion::TLSv1_0) => 2,
        _ => 1,
    }
}

/// probeInterval: at most maxProbesPerSecond, and probe
/// traffic at most maxProbeCapacityPct of capacity.
pub(crate) fn nq_probe_interval(capacity: i64, probe_bytes: i64) -> Duration {
    let mut interval = Duration::from_secs(1) / NQ_SETTINGS.max_probes_per_second as u32;
    if capacity <= 0 || probe_bytes <= 0 || NQ_SETTINGS.max_probe_capacity_pct <= 0.0 {
        return interval;
    }
    let bits_per_round = (probe_bytes * 2) as f64 * 8.0;
    let min_seconds = bits_per_round / (capacity as f64 * NQ_SETTINGS.max_probe_capacity_pct);
    if min_seconds <= 0.0 {
        return interval;
    }
    let capacity_interval = Duration::from_secs_f64(min_seconds);
    if capacity_interval > interval {
        interval = capacity_interval;
    }
    interval
}

pub(crate) fn nq_split_runtime_budget(total: Duration, directions: u32) -> (Duration, Duration) {
    if directions <= 1 {
        return (total, total);
    }
    let first = total / directions;
    (first, total - first)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn nq_progress_message(
    phase: i32,
    download_capacity: i64,
    upload_capacity: i64,
    download_rpm: i32,
    upload_rpm: i32,
    idle_latency_ms: i32,
    elapsed_ms: i64,
    is_final: bool,
    error: &str,
    accuracies: [i32; 4],
) -> Vec<u8> {
    use proto_wire as pw;
    let mut out = Vec::new();
    pw::int32(&mut out, 1, phase);
    if download_capacity != 0 {
        pw::int64(&mut out, 2, download_capacity);
    }
    if upload_capacity != 0 {
        pw::int64(&mut out, 3, upload_capacity);
    }
    if download_rpm != 0 {
        pw::int32(&mut out, 4, download_rpm);
    }
    if upload_rpm != 0 {
        pw::int32(&mut out, 5, upload_rpm);
    }
    if idle_latency_ms != 0 {
        pw::int32(&mut out, 6, idle_latency_ms);
    }
    if elapsed_ms != 0 {
        pw::int64(&mut out, 7, elapsed_ms);
    }
    if is_final {
        pw::boolean(&mut out, 8, true);
    }
    if !error.is_empty() {
        pw::string(&mut out, 9, error);
    }
    if accuracies[0] != 0 {
        pw::int32(&mut out, 10, accuracies[0]);
    }
    if accuracies[1] != 0 {
        pw::int32(&mut out, 11, accuracies[1]);
    }
    if accuracies[2] != 0 {
        pw::int32(&mut out, 12, accuracies[2]);
    }
    if accuracies[3] != 0 {
        pw::int32(&mut out, 13, accuracies[3]);
    }
    out
}
