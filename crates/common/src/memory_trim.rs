//! Host memory-pressure trim + idle-wake scheduling
//! helpers (detail batch 6).
//!
//! Official sing-box has no Android low-memory entry point:
//! `experimental/libbox` exposes no onTrimMemory/onLowMemory
//! hook, and memory pressure is handled only by the
//! oom-killer adaptive timer (`service/oomkiller/timer.go`,
//! min 100ms / max 10s backoff, `releaseIdleMemory` /
//! `releaseMemory` calling `debug.FreeOSMemory`) plus
//! `debug.SetMemoryLimit` in `experimental/libbox/setup.go`.
//! This kernel is a Rust `.so` inside the SBR Android
//! process, so the host's `ComponentCallbacks2.onTrimMemory`
//! / `onLowMemory` signal is worth wiring explicitly: it is
//! the one moment the OS tells us reclaiming now avoids a
//! process kill later. The graded levels below keep a
//! moderate signal cheap (pooled buffers only, no DNS cache
//! flush that would force re-resolution churn) and reserve
//! the full cache clear + forced allocator collect for
//! critical pressure. A coalescing gate stops a burst of
//! trim callbacks from repeatedly clearing caches
//! (thrash): same-or-lower level inside the window is a
//! no-op, a higher level always runs.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Graded trim severity, mapped from Android
/// `ComponentCallbacks2` TRIM_MEMORY_* constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryTrimLevel {
    /// RUNNING_MODERATE (5) / UI_HIDDEN (20): release
    /// pooled buffers down to low-water only.
    Moderate,
    /// RUNNING_LOW (10) / BACKGROUND (40): empty the pool,
    /// drop releasable caches, non-forced allocator collect.
    Low,
    /// RUNNING_CRITICAL (15) / MODERATE (60) /
    /// COMPLETE (80, also the onLowMemory signal): empty
    /// the pool, drop caches, forced allocator collect,
    /// arm the oom-killer growth-rate baseline.
    Critical,
}

impl MemoryTrimLevel {
    /// Map an Android TRIM_MEMORY_* constant; `None` for
    /// values Android does not define (callers error
    /// explicitly instead of guessing a severity).
    pub fn from_android_trim_level(level: i32) -> Option<Self> {
        match level {
            5 | 20 => Some(Self::Moderate),
            10 | 40 => Some(Self::Low),
            15 | 60 | 80 => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Moderate => "moderate",
            Self::Low => "low",
            Self::Critical => "critical",
        }
    }
}

/// Coalescing window for repeated trim callbacks.
pub const TRIM_COALESCE_WINDOW: Duration = Duration::from_secs(5);

/// Pure coalescing gate (clock injected for tests): a trim
/// runs when no trim ran inside the window, or when its
/// level is higher than the last executed level.
#[derive(Debug, Default)]
pub struct TrimGate {
    last: Option<(MemoryTrimLevel, Instant)>,
}

impl TrimGate {
    pub fn decide(&mut self, level: MemoryTrimLevel, now: Instant) -> bool {
        if let Some((last_level, at)) = self.last {
            if level <= last_level && now.duration_since(at) < TRIM_COALESCE_WINDOW {
                return false;
            }
        }
        self.last = Some((level, now));
        true
    }
}

/// Process-wide gate: the supported shape is one running
/// service per process and the buffer pool it trims is
/// already process-global, so the gate is too.
pub fn trim_gate_decide(level: MemoryTrimLevel) -> bool {
    static GATE: Mutex<TrimGate> = Mutex::new(TrimGate { last: None });
    GATE.lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .decide(level, Instant::now())
}

/// Return free allocator pages to the OS
/// (`debug.FreeOSMemory` analogue). Returns whether a
/// collect actually ran on this platform/build.
///
/// Android: the ffi crate installs mimalloc as the global
/// allocator and enables the `mimalloc-collect` feature of
/// this crate, which links `mi_collect` from the mimalloc
/// static library already in the `.so`. Without that
/// feature (any other Android binary, which would be on
/// scudo) this is a no-op rather than an undefined symbol.
/// Linux/glibc: `malloc_trim(0)`. Elsewhere: no-op.
pub fn allocator_collect(force: bool) -> bool {
    #[cfg(all(target_os = "android", feature = "mimalloc-collect"))]
    {
        extern "C" {
            fn mi_collect(force: bool);
        }
        // SAFETY: mi_collect is mimalloc's documented
        // thread-safe collect entry; the symbol is present
        // because the feature is only enabled by the crate
        // that links mimalloc as global allocator.
        unsafe { mi_collect(force) };
        true
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let _ = force;
        // SAFETY: malloc_trim is thread-safe; pad 0 keeps
        // no free top-of-heap space.
        unsafe { libc::malloc_trim(0) };
        true
    }
    #[cfg(not(any(
        all(target_os = "android", feature = "mimalloc-collect"),
        all(target_os = "linux", target_env = "gnu")
    )))]
    {
        let _ = force;
        false
    }
}

/// Exponential idle-wake backoff for poll loops that cannot
/// be made event-driven (file mtime watchers, the debug
/// watchdog): start at `min`, double per idle round up to
/// `max`, reset to `min` on activity. Same shape as the
/// official oom-killer timer's interval adaptation
/// (`service/oomkiller/timer.go` intervalForState).
#[derive(Debug, Clone, Copy)]
pub struct WakeBackoff {
    min: Duration,
    max: Duration,
    current: Duration,
}

impl WakeBackoff {
    pub fn new(min: Duration, max: Duration) -> Self {
        Self {
            min,
            max: max.max(min),
            current: min,
        }
    }

    /// Delay to sleep before the next idle poll; doubles
    /// the following delay up to the cap.
    pub fn next_idle(&mut self) -> Duration {
        let delay = self.current;
        self.current = (self.current * 2).min(self.max);
        delay
    }

    /// Activity observed: back to the minimum delay.
    pub fn reset(&mut self) {
        self.current = self.min;
    }
}

/// Next periodic deadline: `previous + interval`, but if
/// that is already past (work overran the period, or the
/// device slept), skip the missed beats instead of
/// bursting catch-up rounds — the next deadline is one
/// interval from `now`. Mirrors `time.Ticker` dropping
/// ticks for slow receivers (official urltest loopCheck,
/// `protocol/group/urltest.go`).
pub fn next_deadline(previous: Instant, interval: Duration, now: Instant) -> Instant {
    let candidate = previous + interval;
    if candidate > now {
        candidate
    } else {
        now + interval
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_trim_levels_map_graded() {
        assert_eq!(
            MemoryTrimLevel::from_android_trim_level(5),
            Some(MemoryTrimLevel::Moderate)
        );
        assert_eq!(
            MemoryTrimLevel::from_android_trim_level(20),
            Some(MemoryTrimLevel::Moderate)
        );
        assert_eq!(
            MemoryTrimLevel::from_android_trim_level(10),
            Some(MemoryTrimLevel::Low)
        );
        assert_eq!(
            MemoryTrimLevel::from_android_trim_level(40),
            Some(MemoryTrimLevel::Low)
        );
        for critical in [15, 60, 80] {
            assert_eq!(
                MemoryTrimLevel::from_android_trim_level(critical),
                Some(MemoryTrimLevel::Critical)
            );
        }
        assert_eq!(MemoryTrimLevel::from_android_trim_level(0), None);
        assert_eq!(MemoryTrimLevel::from_android_trim_level(999), None);
    }

    #[test]
    fn trim_gate_coalesces_same_or_lower_but_not_higher() {
        let mut gate = TrimGate::default();
        let start = Instant::now();
        assert!(gate.decide(MemoryTrimLevel::Low, start));
        // Burst inside the window: same and lower coalesce.
        assert!(!gate.decide(MemoryTrimLevel::Low, start + Duration::from_secs(1)));
        assert!(!gate.decide(MemoryTrimLevel::Moderate, start + Duration::from_secs(2)));
        // Escalation always runs, and re-arms the window.
        assert!(gate.decide(MemoryTrimLevel::Critical, start + Duration::from_secs(3)));
        assert!(!gate.decide(MemoryTrimLevel::Critical, start + Duration::from_secs(4)));
        // After the window a repeat runs again.
        assert!(gate.decide(
            MemoryTrimLevel::Critical,
            start + Duration::from_secs(3) + TRIM_COALESCE_WINDOW
        ));
    }

    #[test]
    fn wake_backoff_doubles_to_cap_and_resets() {
        let mut backoff = WakeBackoff::new(Duration::from_secs(1), Duration::from_secs(10));
        let delays: Vec<u64> = (0..6).map(|_| backoff.next_idle().as_secs()).collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 10, 10]);
        backoff.reset();
        assert_eq!(backoff.next_idle(), Duration::from_secs(1));
    }

    #[test]
    fn next_deadline_keeps_cadence_and_skips_missed_beats() {
        let start = Instant::now();
        let interval = Duration::from_secs(180);
        // Work finished inside the period: cadence anchored
        // to the previous deadline, not to completion time.
        assert_eq!(
            next_deadline(start, interval, start + Duration::from_secs(30)),
            start + interval
        );
        // Overrun/suspend past the deadline: one interval
        // from now, no catch-up burst.
        let late = start + Duration::from_secs(600);
        assert_eq!(next_deadline(start, interval, late), late + interval);
    }
}
