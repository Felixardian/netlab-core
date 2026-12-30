//! Brutal fixed-rate congestion control (hysteria / sing-quic
//! `hysteria/congestion`): the sender ignores loss signals and
//! sizes the congestion window from the configured rate, the
//! smoothed RTT and the observed ACK rate:
//! `window = rate * rtt / ack_rate`, ack_rate clamped to
//! [0.8, 1.0], pacing rate = configured rate. Deviation: ACK
//! rate is an EWMA of acked/(acked+lost) bytes rather than
//! sing-quic's time buckets. Original window and clamps are
//! unchanged for unpaced callers. Hy2 outbound uses
//! a separate datagram clock and a two-BDP congestion window.

mod pacing;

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
    socket_paced: bool,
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
            logger.log_tagged_lazy(common::LogLevel::Debug, &self.log_tag, || {
                format!(
                    "[brutal] ACK rate: {:.2} (total={}, ack={}, loss={}, rtt={})",
                    self.ack_rate,
                    self.acked_total + self.lost_total,
                    self.acked_total,
                    self.lost_total,
                    self.rtt.as_millis()
                )
            });
        }
    }
}

impl Brutal {
    fn window_bytes(&self) -> u64 {
        let rate_bytes = self.bps as f64 / 8.0;
        let window = rate_bytes * self.rtt.as_secs_f64() / self.ack_rate.clamp(0.8, 1.0);
        if self.socket_paced {
            // sing-quic hysteria/congestion/brutal.go keeps two BDPs.
            // Quinn blocks at >= cwnd, so exactly two MTUs can stall on
            // delayed ACKs. Allow one Quinn batch even for a tiny RTT.
            ((window * 2.0) as u64).max(u64::from(self.mtu) * 11)
        } else {
            (window as u64).max(self.mtu as u64 * 2)
        }
    }
}

impl quinn::congestion::ControllerFactory for BrutalConfig {
    fn build(
        self: Arc<Self>,
        _now: std::time::Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        Box::new(Brutal {
            socket_paced: false,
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

#[derive(Debug, Default, Clone, Copy)]
struct Switch {
    rate: Option<(u64, bool)>,
    socket_paced: bool,
}

/// Per-connection Brutal switch for hysteria2 clients and servers
/// (sing-quic `hysteria2/client.go` and `hysteria2/service.go`).
/// Quinn fixes the factory before the HTTP/3 exchange. Install a
/// fresh handle with a BBR fallback and switch only that connection
/// after a successful auth with a negotiated rate.
#[derive(Debug, Clone, Default)]
pub struct DynamicBrutalHandle {
    state: Arc<std::sync::Mutex<Switch>>,
}

impl DynamicBrutalHandle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Switch this connection to Brutal at `bps` bits/s;
    /// `debug` is the inbound `brutal_debug` flag.
    pub fn set_brutal(&self, bps: u64, debug: bool) {
        self.state.lock().unwrap().rate = Some((bps, debug));
    }

    pub fn brutal_rate(&self) -> Option<(u64, bool)> {
        self.state.lock().unwrap().rate
    }
}

pub struct DynamicBrutalConfig {
    pub fallback: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>,
    pub handle: DynamicBrutalHandle,
    pub logger: Option<Arc<common::Logger>>,
    pub log_tag: String,
}

struct DynamicBrutal {
    fallback: Box<dyn quinn::congestion::Controller>,
    handle: DynamicBrutalHandle,
    logger: Option<Arc<common::Logger>>,
    log_tag: String,
    mtu: u16,
    // Interior mutability: window()/metrics() take &self but
    // must observe a rate set from the auth task.
    brutal: std::sync::Mutex<Option<Brutal>>,
}

impl DynamicBrutal {
    /// Materialize/update the Brutal sender from the handle;
    /// returns true when Brutal is active.
    fn sync(&self) -> bool {
        let switch = *self.handle.state.lock().unwrap();
        let Some((bps, debug)) = switch.rate else {
            return false;
        };
        let mut slot = self.brutal.lock().unwrap();
        match slot.as_mut() {
            Some(brutal) => {
                brutal.bps = bps;
                brutal.debug = debug;
            }
            None => {
                *slot = Some(Brutal {
                    socket_paced: switch.socket_paced,
                    bps,
                    mtu: self.mtu,
                    rtt: Duration::from_millis(100),
                    ack_rate: 1.0,
                    debug,
                    logger: self.logger.clone(),
                    log_tag: self.log_tag.clone(),
                    acked_total: 0,
                    lost_total: 0,
                    last_debug: None,
                });
            }
        }
        true
    }
}

impl quinn::congestion::ControllerFactory for DynamicBrutalConfig {
    fn build(
        self: Arc<Self>,
        now: std::time::Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        Box::new(DynamicBrutal {
            fallback: self.fallback.clone().build(now, current_mtu),
            handle: self.handle.clone(),
            logger: self.logger.clone(),
            log_tag: self.log_tag.clone(),
            mtu: current_mtu,
            brutal: std::sync::Mutex::new(None),
        })
    }
}

impl quinn::congestion::Controller for DynamicBrutal {
    fn on_sent(&mut self, now: std::time::Instant, bytes: u64, last_packet_number: u64) {
        if !self.sync() {
            self.fallback.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: std::time::Instant,
        sent: std::time::Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        if self.sync() {
            self.brutal.lock().unwrap().as_mut().unwrap().on_ack(
                now,
                sent,
                bytes,
                app_limited,
                rtt,
            );
        } else {
            self.fallback.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(
        &mut self,
        now: std::time::Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if !self.sync() {
            self.fallback
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: std::time::Instant,
        sent: std::time::Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if self.sync() {
            self.brutal
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        } else {
            self.fallback
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.fallback.on_mtu_update(new_mtu);
        if let Some(brutal) = self.brutal.lock().unwrap().as_mut() {
            brutal.on_mtu_update(new_mtu);
        }
    }

    fn window(&self) -> u64 {
        if self.sync() {
            self.brutal.lock().unwrap().as_ref().unwrap().window()
        } else {
            self.fallback.window()
        }
    }

    fn metrics(&self) -> quinn::congestion::ControllerMetrics {
        if self.sync() {
            self.brutal.lock().unwrap().as_ref().unwrap().metrics()
        } else {
            self.fallback.metrics()
        }
    }

    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(DynamicBrutal {
            fallback: self.fallback.clone_box(),
            handle: self.handle.clone(),
            logger: self.logger.clone(),
            log_tag: self.log_tag.clone(),
            mtu: self.mtu,
            brutal: std::sync::Mutex::new(self.brutal.lock().unwrap().clone()),
        })
    }

    fn initial_window(&self) -> u64 {
        if self.sync() {
            self.brutal
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .initial_window()
        } else {
            self.fallback.initial_window()
        }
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
            socket_paced: false,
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
        let mut paced = tiny;
        paced.socket_paced = true;
        assert_eq!(paced.window_bytes(), 11 * 1200);
        paced.rtt = Duration::from_millis(100);
        paced.bps = 100_000_000;
        paced.ack_rate = 1.0;
        assert_eq!(paced.window_bytes(), 2_500_000);
    }

    #[test]
    fn dynamic_brutal_switches_per_connection_after_auth() {
        use quinn::congestion::ControllerFactory as _;
        let handle = DynamicBrutalHandle::new();
        let config = Arc::new(DynamicBrutalConfig {
            fallback: Arc::new(quinn::congestion::BbrConfig::default()),
            handle: handle.clone(),
            logger: None,
            log_tag: "inbound/hysteria2[test]".into(),
        });
        let mut controller = config.build(std::time::Instant::now(), 1200);
        // Before auth: fallback BBR, no pacing rate from Brutal.
        assert_eq!(handle.brutal_rate(), None);
        assert_ne!(controller.metrics().pacing_rate, Some(100_000_000));
        // Auth sets this connection's rate: window/pacing switch
        // to Brutal (100 Mbps, initial 100ms RTT -> 1.25 MB).
        handle.set_brutal(100_000_000, true);
        assert_eq!(handle.brutal_rate(), Some((100_000_000, true)));
        assert_eq!(controller.window(), 1_250_000);
        assert_eq!(controller.metrics().pacing_rate, Some(100_000_000));
        // A second connection's handle is unaffected (逐连接).
        let other = DynamicBrutalHandle::new();
        assert_eq!(other.brutal_rate(), None);
        // Rate update keeps the sender (re-auth / renegotiation).
        handle.set_brutal(50_000_000, false);
        assert_eq!(controller.window(), 625_000);
        controller.on_mtu_update(1400);
        assert_eq!(controller.window(), 625_000);
    }
}
