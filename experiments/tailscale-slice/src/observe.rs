//! In-process aggregate observation, tied to the callsites in 0.8.1.
//! No events, spans, addresses, keys, payloads or formatted errors are saved.
use std::{
    fmt::{self, Write},
    sync::{
        Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::Instant,
};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};

pub struct Observer;
static PROGRESS: AtomicU8 = AtomicU8::new(0);
pub fn progress() -> u8 {
    PROGRESS.load(Ordering::SeqCst)
}
static PATH: AtomicU8 = AtomicU8::new(0);
static NOISE: Mutex<(Option<Instant>, Option<u64>)> = Mutex::new((None, None));
fn noise_clock() -> std::sync::MutexGuard<'static, (Option<Instant>, Option<u64>)> {
    // A failed observer must not cause another panic during cleanup. A partial
    // measurement cannot be trusted; discard it without touching panic counts.
    match NOISE.lock() {
        Ok(clock) => clock,
        Err(poisoned) => {
            let mut clock = poisoned.into_inner();
            *clock = (None, None);
            NOISE.clear_poison();
            clock
        }
    }
}
pub fn reset() {
    PROGRESS.store(0, Ordering::SeqCst);
    PATH.store(0, Ordering::SeqCst);
    *noise_clock() = (None, None);
}
pub fn noise_us() -> Option<u64> {
    noise_clock().1
}
pub fn path() -> u8 {
    PATH.load(Ordering::SeqCst)
}

// The upstream endpoint Debug impl writes "udp:" / "derp:" before the address.
// Stop formatting on that first write. Unknown formats yield no evidence.
#[derive(Default)]
struct Kind(u8);
impl Write for Kind {
    fn write_str(&mut self, first: &str) -> fmt::Result {
        self.0 = if first.starts_with("udp:") {
            1
        } else if first.starts_with("derp:") {
            2
        } else {
            0
        };
        Err(fmt::Error)
    }
}
impl Visit for Kind {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if matches!(field.name(), "from_ep" | "endpoint") {
            let _ = write!(self, "{value:?}");
            let shift = if field.name() == "from_ep" { 2 } else { 0 };
            PATH.fetch_or(self.0 << shift, Ordering::SeqCst);
        }
    }
}
impl Subscriber for Observer {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        m.is_event()
            && match m.target() {
                "ts_dataplane::async_tokio" => {
                    m.fields().field("endpoint").is_some() || m.fields().field("from_ep").is_some()
                }
                // Start and completion of control NoiseIK. Pin source lines to avoid
                // ever formatting an arbitrary event message or inspecting its URL.
                "ts_control::client::connect" => matches!(m.line(), Some(250 | 273)),
                "ts_control::client::register" => m.line() == Some(172),
                "ts_control::control_dialer" => matches!(m.line(), Some(202 | 206 | 238 | 263)),
                _ => false,
            }
    }
    fn event(&self, e: &Event<'_>) {
        let m = e.metadata();
        if !self.enabled(m) {
            return;
        }
        if m.target() == "ts_dataplane::async_tokio" {
            e.record(&mut Kind::default());
        } else if m.target() == "ts_control::client::register" {
            PROGRESS.fetch_or(32, Ordering::SeqCst);
        } else if m.target() == "ts_control::control_dialer" {
            let flag = match m.line() {
                Some(202) => 1,
                Some(206) => 2,
                Some(238) => 4,
                Some(263) => 16,
                _ => 0,
            };
            PROGRESS.fetch_or(flag, Ordering::SeqCst);
        } else {
            let mut clock = noise_clock();
            if m.line() == Some(250) {
                PROGRESS.fetch_or(8, Ordering::SeqCst);
                clock.0 = Some(Instant::now());
            } else if let Some(t) = clock.0.take() {
                clock.1.get_or_insert(t.elapsed().as_micros() as u64);
            }
        }
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn observer_keeps_only_direction_and_kind() {
        struct Ep(&'static str);
        impl fmt::Debug for Ep {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.0)?;
                panic!("observer read beyond transport prefix")
            }
        }
        tracing::subscriber::with_default(Observer, || {
            reset();
            tracing::trace!(target:"ts_dataplane::async_tokio",endpoint=?Ep("udp:"));
            tracing::trace!(target:"ts_dataplane::async_tokio",from_ep=?Ep("derp:"));
            tracing::trace!(target:"unrelated",endpoint=?Ep("udp:"));
            assert_eq!(path(), 9);
            reset();
            assert_eq!(path(), 0);
        });
    }
    #[test]
    fn only_transport_prefixes_are_recognized() {
        for (s, n) in [("udp:", 1), ("derp:", 2), ("other", 0)] {
            let mut sink = Kind::default();
            assert!(sink.write_str(s).is_err());
            assert_eq!(sink.0, n);
        }
    }
}
