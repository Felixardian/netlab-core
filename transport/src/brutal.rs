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

#[derive(Clone)]
pub struct BrutalConfig {
    /// Configured send rate in bits per second.
    pub bps: u64,
    /// brutal_debug: 2s debug log of ACK rate samples
    /// (sing-quic hysteria/congestion brutal.go debugPrint).
    pub debug: bool,
    pub logger: Option<Arc<common::Logger>>,
    /// Per-instance logger tag of the owning outbound/inbound
    /// (brutal_debug prints through the instance logger
    /// upstream, sing-quic hysteria/congestion).
    pub log_tag: String,
}

#[derive(Clone)]
struct Brutal {
    bps: u64,
    mtu: u16,
    rtt: Duration,
    ack_rate: f64,
    debug: bool,
    logger: Option<Arc<common::Logger>>,
    log_tag: String,
    acked_total: u64,
    lost_total: u64,
    last_debug: Option<std::time::Instant>,
}

impl Brutal {
    fn debug_print(&mut self, now: std::time::Instant) {
        if !self.debug {
            return;
        }
        if self
            .last_debug
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(2))
        {
            return;
        }
        self.last_debug = Some(now);
        if let Some(logger) = &self.logger {
            logger.log_tagged(
                common::LogLevel::Debug,
                &self.log_tag,
                format!(
                    "[brutal] ACK rate: {:.2} (total={}, ack={}, loss={}, rtt={})",
                    self.ack_rate,
                    self.acked_total + self.lost_total,
                    self.acked_total,
                    self.lost_total,
                    self.rtt.as_millis()
                ),
            );
        }
    }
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
            debug: self.debug,
            logger: self.logger.clone(),
            log_tag: self.log_tag.clone(),
            acked_total: 0,
            lost_total: 0,
            last_debug: None,
        })
    }
}

impl quinn::congestion::Controller for Brutal {
    fn on_ack(
        &mut self,
        now: std::time::Instant,
        _sent: std::time::Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.rtt = rtt.get();
        self.acked_total += bytes;
        self.debug_print(now);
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
            self.lost_total += lost_bytes;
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
            debug: false,
            logger: None,
            log_tag: String::new(),
            acked_total: 0,
            lost_total: 0,
            last_debug: None,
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
