//! NTP-corrected clock (official: sing `common/ntp`
//! TimeService, injected per box via `box.go`
//! TimeServiceWrapper and read by consumers through
//! `ntp.TimeFuncFromContext`: std/uTLS/REALITY TLS configs,
//! urltest, vmess, shadowsocks-2022, IKEv2, MASQUE, naive
//! QUIC, ccm/ocm).
//!
//! Deviation: upstream scopes the offset to one box context;
//! here it is process-global (last sync wins, cleared when a
//! box starts without NTP enabled), matching the existing
//! process-global cert-store / dialer-option seams. Hosts
//! running several boxes with different NTP settings in one
//! process share the most recent offset.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static OFFSET_NANOS: AtomicI64 = AtomicI64::new(0);
static HAS_OFFSET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Install (or clear, with `None`) the NTP clock offset.
pub fn set_time_offset_nanos(offset: Option<i64>) {
    match offset {
        Some(nanos) => {
            OFFSET_NANOS.store(nanos, Ordering::SeqCst);
            HAS_OFFSET.store(true, Ordering::SeqCst);
        }
        None => {
            OFFSET_NANOS.store(0, Ordering::SeqCst);
            HAS_OFFSET.store(false, Ordering::SeqCst);
        }
    }
}

/// Last synced offset in nanoseconds, if any sync happened.
pub fn time_offset_nanos() -> Option<i64> {
    if HAS_OFFSET.load(Ordering::SeqCst) {
        Some(OFFSET_NANOS.load(Ordering::SeqCst))
    } else {
        None
    }
}

/// Upstream `TimeService.TimeFunc`: system time plus the NTP
/// offset; plain system time before the first sync.
pub fn time_now() -> SystemTime {
    let offset = OFFSET_NANOS.load(Ordering::SeqCst);
    apply_offset(SystemTime::now(), offset)
}

pub fn apply_offset(now: SystemTime, offset_nanos: i64) -> SystemTime {
    if offset_nanos >= 0 {
        now + Duration::from_nanos(offset_nanos as u64)
    } else {
        // SystemTime subtraction succeeds before the epoch on
        // Unix; clamp explicitly.
        let sub = Duration::from_nanos(offset_nanos.unsigned_abs());
        match now.duration_since(UNIX_EPOCH) {
            Ok(since) if since >= sub => now - sub,
            _ => UNIX_EPOCH,
        }
    }
}

/// Corrected Unix seconds (0 before epoch, saturating).
pub fn unix_now_secs() -> u64 {
    time_now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Corrected Unix nanoseconds since epoch (0 before epoch).
pub fn unix_now_nanos() -> u128 {
    time_now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // The offset is process-global; serialize the tests that
    // mutate it so parallel test threads do not race.
    static LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn offset_applies_and_clears() {
        let _guard = LOCK.lock().unwrap();
        set_time_offset_nanos(None);
        assert_eq!(time_offset_nanos(), None);
        let plain = unix_now_secs() as i64;
        set_time_offset_nanos(Some(3600 * 1_000_000_000));
        assert_eq!(time_offset_nanos(), Some(3_600_000_000_000));
        let shifted = unix_now_secs() as i64;
        assert!((shifted - plain - 3600).abs() <= 1, "{plain} -> {shifted}");
        set_time_offset_nanos(Some(-3600 * 1_000_000_000));
        let back = unix_now_secs() as i64;
        assert!((plain - back - 3600).abs() <= 1, "{plain} -> {back}");
        set_time_offset_nanos(None);
        assert_eq!(time_offset_nanos(), None);
    }

    #[test]
    fn apply_offset_clamps_before_epoch() {
        let t = apply_offset(UNIX_EPOCH, -5_000_000_000);
        assert_eq!(t, UNIX_EPOCH);
        let t = apply_offset(UNIX_EPOCH, 1_500_000_000);
        assert_eq!(t.duration_since(UNIX_EPOCH).unwrap().as_millis(), 1500);
    }
}
