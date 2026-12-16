//! Brutal fixed-rate congestion control (hysteria / sing-quic
//! `hysteria/congestion`): the sender ignores loss signals and
//! sizes the congestion window from the configured rate, the
//! smoothed RTT and the observed ACK rate:
//! `window = rate * rtt / ack_rate`, ack_rate clamped to
//! [0.8, 1.0], pacing rate = configured rate. Deviation: ACK
//! rate is an EWMA of acked/(acked+lost) bytes rather than
//! sing-quic's per-RTT sampling buckets; the window formula
//! and clamps follow upstream.

use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct BrutalConfig {
    /// Configured send rate in bits per second.
    pub bps: u64,
}

#[derive(Debug, Clone)]
struct Brutal {
    bps: u64,
    mtu: u16,
    rtt: Duration,
    ack_rate: f64,
}

impl Brutal {
    fn window_bytes(&self) -> u64 {
        let rate_bytes = self.bps as f64 / 8.0;
        let window = rate_bytes * self.rtt.as_secs_f64() / self.ack_rate.clamp(0.8, 1.0);
        (window as u64).max(self.mtu as u64 * 2)
    }
}

impl quinn::congestion::ControllerFactory for BrutalConfig {
    fn build(
        self: Arc<Self>,
        _now: std::time::Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        Box::new(Brutal {
            bps: self.bps,
            mtu: current_mtu,
            // sing-quic starts from a 100ms RTT estimate until
            // the first ACK sample arrives.
            rtt: Duration::from_millis(100),
            ack_rate: 1.0,
        })
    }
}

impl quinn::congestion::Controller for Brutal {
    fn on_ack(
        &mut self,
        _now: std::time::Instant,
        _sent: std::time::Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.rtt = rtt.get();
        if bytes > 0 {
            // EWMA toward 1.0 on ACKs, weighted by batch size.
            let weight = (bytes as f64 / 65536.0).min(0.5);
            self.ack_rate += (1.0 - self.ack_rate) * weight;
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: std::time::Instant,
        _sent: std::time::Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes > 0 {
            let weight = (lost_bytes as f64 / 65536.0).min(0.5);
            self.ack_rate *= 1.0 - weight;
            self.ack_rate = self.ack_rate.clamp(0.8, 1.0);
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
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.bps);
        metrics
    }

    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window_bytes()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_window_formula() {
        // 100 Mbps, 100ms RTT, ack_rate 1.0 -> 1.25 MB window.
        let brutal = Brutal {
            bps: 100_000_000,
            mtu: 1200,
            rtt: Duration::from_millis(100),
            ack_rate: 1.0,
        };
        assert_eq!(brutal.window_bytes(), 1_250_000);
        // ack_rate clamped at 0.8 inflates the window by 1/0.8.
        let lossy = Brutal {
            ack_rate: 0.5,
            ..brutal.clone()
        };
        assert_eq!(lossy.window_bytes(), 1_562_500);
        // Tiny rate still gets 2 MTU minimum.
        let tiny = Brutal {
            bps: 8_000,
            rtt: Duration::from_millis(1),
            ..brutal
        };
        assert_eq!(tiny.window_bytes(), 2400);
    }
}
