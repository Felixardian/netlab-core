// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Whether a detour NTP exchange resolves the server domain
/// locally before dialing (common/dialer NewWithOptions:
/// detour + explicit domain_resolver server).
pub(crate) fn ntp_detour_resolves_locally(server: &str, domain_resolver: Option<&str>) -> bool {
    server.parse::<std::net::IpAddr>().is_err()
        && domain_resolver.is_some_and(|tag| !tag.is_empty())
}

/// Next ticker grid index after a sync that finished at
/// `elapsed` (Go time.Ticker: missed ticks collapse into one
/// queued tick, so at most one immediate re-sync).
pub(crate) fn ntp_next_tick(tick: u128, elapsed: Duration, interval: Duration) -> u128 {
    let next = tick + 1;
    if interval.is_zero() {
        return next;
    }
    // If at least one whole tick beyond `next` was missed,
    // jump to the last grid point already reached: that tick
    // fires immediately (the one queued tick), the following
    // one is in the future again.
    let reached = elapsed.as_nanos() / interval.as_nanos();
    if reached > next {
        reached
    } else {
        next
    }
}

pub(crate) fn apply_offset(now: SystemTime, offset_nanos: i64) -> SystemTime {
    // Checked: a bogus server can report an offset near the
    // i64-nanosecond range; upstream time.Add saturates
    // instead of panicking.
    if offset_nanos >= 0 {
        now.checked_add(Duration::from_nanos(offset_nanos as u64))
            .unwrap_or(now)
    } else {
        now.checked_sub(Duration::from_nanos(offset_nanos.unsigned_abs()))
            .unwrap_or(now)
    }
}

/// sing `common/ntp` TimeLayout in local time:
/// "2006-01-02 15:04:05 -0700".
pub(crate) fn format_ntp_time(now: SystemTime) -> String {
    let unix_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(|e| -(e.duration().as_secs() as i64));
    let Ok(timestamp) = jiff::Timestamp::from_second(unix_secs) else {
        return format!("{unix_secs} (unix)");
    };
    let zoned = timestamp.to_zoned(jiff::tz::TimeZone::system());
    let offset_secs = zoned.offset().seconds();
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let offset_abs = offset_secs.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {sign}{:02}{:02}",
        zoned.year(),
        zoned.month(),
        zoned.day(),
        zoned.hour(),
        zoned.minute(),
        zoned.second(),
        offset_abs / 3600,
        (offset_abs % 3600) / 60,
    )
}

/// sing `common/ntp` SetSystemTime: settimeofday on
/// linux/darwin, SetSystemTime on windows, ErrInvalid on
/// other platforms (including Android). Implemented here for
/// Linux via clock_settime(CLOCK_REALTIME) (same effect);
/// darwin/windows return an explicit error, which the caller
/// logs like upstream logs a SetSystemTime failure.
pub(crate) fn set_system_time(now: SystemTime) -> Result<(), CoreError> {
    #[cfg(target_os = "linux")]
    {
        let unix = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| msg("set system time: time before unix epoch"))?;
        let timespec = libc::timespec {
            tv_sec: unix.as_secs() as libc::time_t,
            tv_nsec: i64::from(unix.subsec_nanos()) as _,
        };
        let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &timespec) };
        if rc != 0 {
            return Err(msg(format!(
                "set system time: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = now;
        Err(msg(
            "set system time: unsupported on this platform (write_to_system)",
        ))
    }
}

/// sing `common/ntp` Exchange request packet: LI=3
/// (LeapNotInSync), VN=4, Mode=3 (client), transmit timestamp
/// filled with 8 random bytes (upstream anti-spoofing; falls
/// back to the current timestamp if the RNG fails).
pub(crate) fn ntp_request() -> [u8; 48] {
    let mut transmit = [0u8; 8];
    if getrandom::fill(&mut transmit).is_err() {
        let (secs, frac) = ntp_timestamp(SystemTime::now());
        transmit[0..4].copy_from_slice(&secs.to_be_bytes());
        transmit[4..8].copy_from_slice(&frac.to_be_bytes());
    }
    ntp_request_with_transmit(transmit)
}

pub(crate) fn ntp_request_with_transmit(transmit: [u8; 8]) -> [u8; 48] {
    let mut packet = [0u8; 48];
    packet[0] = 0b11_100_011;
    packet[40..48].copy_from_slice(&transmit);
    packet
}

pub(crate) fn ntp_timestamp(now: SystemTime) -> (u32, u32) {
    // NTP epoch 1900-01-01; unix offset 2208988800 seconds.
    let unix = now.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = (unix.as_secs() + 2_208_988_800) as u32;
    let frac = ((unix.subsec_nanos() as u64 * (1u64 << 32)) / 1_000_000_000) as u32;
    (secs, frac)
}

/// Unix nanoseconds for an NTP timestamp field (sing
/// `common/ntp` ntpTime.Time: 1900 epoch plus the fixed-point
/// duration, no era unwrapping).
pub(crate) fn ntp_field_unix_nanos(field: &[u8]) -> i128 {
    let secs = u32::from_be_bytes(field[0..4].try_into().unwrap()) as i128;
    let frac = u32::from_be_bytes(field[4..8].try_into().unwrap()) as i128;
    (secs - 2_208_988_800) * 1_000_000_000 + ((frac * 1_000_000_000) >> 32)
}

pub(crate) fn unix_nanos(now: SystemTime) -> i128 {
    match now.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

/// Clock offset from a server response, sing `common/ntp`
/// message.go offset(): ((receive - origin) + (transmit -
/// destination)) / 2, where origin is the local send time
/// (upstream overwrites the echoed origin timestamp with it)
/// and destination is the local receive time. No validation
/// of mode/stratum/leap/timestamps: upstream Exchange never
/// calls Response.Validate. A short packet is the only error
/// (upstream binary.Read unexpected EOF).
pub(crate) fn ntp_clock_offset_nanos(
    response: &[u8],
    sent: SystemTime,
    received: SystemTime,
) -> Result<i64, CoreError> {
    if response.len() < 48 {
        return Err(msg("unexpected EOF"));
    }
    let org = unix_nanos(sent);
    let rec = ntp_field_unix_nanos(&response[32..40]);
    let xmt = ntp_field_unix_nanos(&response[40..48]);
    let dst = unix_nanos(received);
    let offset = ((rec - org) + (xmt - dst)) / 2;
    Ok(offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
}

/// sing `common/ntp` Service.Close hook: stops the ticker
/// loop promptly (and aborts an in-flight periodic sync)
/// instead of the loop only noticing engine drop at its
/// next wake check. One token per start_ntp generation;
/// close_ntp cancels the current one, a later start_ntp
/// installs a fresh token.
pub(crate) struct NtpClose {
    closed: AtomicBool,
    notify: tokio::sync::Notify,
}

impl NtpClose {
    pub(crate) fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub(crate) async fn closed_wait(&self) {
        loop {
            // Register before checking so a close landing
            // between the check and the wait is not lost.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }
}
