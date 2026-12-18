//! Structured logging (official: `log/` package — `log/level.go`
//! levels, `log/log.go` factory construction from LogOptions,
//! `log/observable.go` subscription used by clash_api `/logs`).
//!
//! Semantics reproduced:
//! - Levels panic < fatal < error < warn < info < debug < trace;
//!   a message is emitted when its level <= configured level.
//! - Empty configured level means trace (`log/log.go` New).
//! - `disabled` suppresses everything (NOP factory upstream).
//! - `output`: "" / "stderr" -> stderr, "stdout" -> stdout, any
//!   other value is a file path appended to.
//! - `timestamp`: full timestamp prefix; without it, console output
//!   carries a short time prefix and file output none upstream
//!   (`DisableTimestamp: !Timestamp && logFilePath != ""`).
//!
//! Deviations: no colors, no per-connection context ids, timestamp
//! is UTC (upstream uses local time with zone offset), and the
//! observable subscription is a bounded in-memory ring the clash
//! API polls instead of a push channel.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Panic = 0,
    Fatal = 1,
    Error = 2,
    Warn = 3,
    Info = 4,
    Debug = 5,
    Trace = 6,
}

impl Level {
    /// `log/level.go` ParseLevel ("warning" aliases warn).
    pub fn parse(name: &str) -> Option<Level> {
        Some(match name {
            "panic" => Level::Panic,
            "fatal" => Level::Fatal,
            "error" => Level::Error,
            "warn" | "warning" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            "trace" => Level::Trace,
            _ => return None,
        })
    }

    /// `log/level.go` FormatLevel.
    pub fn name(&self) -> &'static str {
        match self {
            Level::Panic => "panic",
            Level::Fatal => "fatal",
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
            Level::Trace => "trace",
        }
    }
}

/// Host log callback (libbox `CommandClientHandler.WriteLogs`).
pub type LogSink = Arc<dyn Fn(Level, &str) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub level: Level,
    pub message: String,
    /// Unix seconds when emitted.
    pub at: u64,
}

enum Sink {
    Stderr,
    Stdout,
    File(std::fs::File),
    /// Test/host capture: entries only land in the ring buffer.
    Capture,
}

pub struct Logger {
    level: Level,
    disabled: bool,
    timestamp: bool,
    to_file: bool,
    sink: Mutex<Sink>,
    ring: Mutex<VecDeque<LogEntry>>,
    /// Host log callback (libbox CommandClientHandler.WriteLogs);
    /// invoked synchronously on the logging thread.
    host_sink: Mutex<Option<LogSink>>,
    /// Warn rate limiting: identical warn messages emit at most
    /// once per window; repeats are counted and reported as a
    /// suppressed suffix on the next emission (deviation from
    /// upstream, which logs every occurrence — a dead DNS/detour
    /// otherwise floods the log with the same warning per query).
    /// Info/error and above are never rate limited.
    warn_seen: Mutex<HashMap<String, (Instant, u64)>>,
}

const WARN_RATE_WINDOW: Duration = Duration::from_secs(10);
const WARN_RATE_CAPACITY: usize = 256;

const RING_CAPACITY: usize = 1024;

impl Logger {
    /// Build from parsed `log` options (official `log/log.go` New).
    /// `output` other than ""/stderr/stdout is a file path; open
    /// failure is reported, not swallowed.
    pub fn new(
        disabled: bool,
        level: Option<&str>,
        output: Option<&str>,
        timestamp: bool,
    ) -> Result<Logger, String> {
        let level = match level {
            None | Some("") => Level::Trace,
            Some(name) => Level::parse(name).ok_or_else(|| format!("unknown log level: {name}"))?,
        };
        let (sink, to_file) = match output {
            None | Some("") | Some("stderr") => (Sink::Stderr, false),
            Some("stdout") => (Sink::Stdout, false),
            Some(path) => (
                Sink::File(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .map_err(|e| format!("open log output {path}: {e}"))?,
                ),
                true,
            ),
        };
        Ok(Logger {
            level,
            disabled,
            timestamp,
            to_file,
            sink: Mutex::new(sink),
            ring: Mutex::new(VecDeque::new()),
            host_sink: Mutex::new(None),
            warn_seen: Mutex::new(HashMap::new()),
        })
    }

    /// Capture-only logger (no console/file output), for tests and
    /// hosts that read entries through `entries`.
    pub fn capture(level: Level) -> Logger {
        Logger {
            level,
            disabled: false,
            timestamp: false,
            to_file: false,
            sink: Mutex::new(Sink::Capture),
            ring: Mutex::new(VecDeque::new()),
            host_sink: Mutex::new(None),
            warn_seen: Mutex::new(HashMap::new()),
        }
    }

    /// Register/clear the host log callback. The callback runs on
    /// whichever thread logs; it must not call back into the logger.
    pub fn set_host_sink(&self, sink: Option<LogSink>) {
        *self.host_sink.lock().unwrap() = sink;
    }

    pub fn level(&self) -> Level {
        self.level
    }

    pub fn enabled(&self, level: Level) -> bool {
        !self.disabled && level <= self.level
    }

    pub fn log(&self, level: Level, message: impl Into<String>) {
        if !self.enabled(level) {
            return;
        }
        let message = message.into();
        let message = if level == Level::Warn {
            match self.rate_limit_warn(message) {
                Some(message) => message,
                None => return,
            }
        } else {
            message
        };
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        {
            let mut ring = self.ring.lock().unwrap();
            if ring.len() >= RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(LogEntry {
                level,
                message: message.clone(),
                at,
            });
        }
        if let Some(sink) = self.host_sink.lock().unwrap().clone() {
            sink(level, &message);
        }
        let line = self.format(level, &message, at);
        let mut sink = self.sink.lock().unwrap();
        match &mut *sink {
            Sink::Stderr => {
                let _ = writeln!(std::io::stderr(), "{line}");
            }
            Sink::Stdout => {
                let _ = writeln!(std::io::stdout(), "{line}");
            }
            Sink::File(file) => {
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
            Sink::Capture => {}
        }
    }

    /// `None` suppresses this repeat; an emission after repeats
    /// carries the suppressed count as a suffix.
    fn rate_limit_warn(&self, message: String) -> Option<String> {
        let now = Instant::now();
        let mut seen = self.warn_seen.lock().unwrap();
        if let Some((last, suppressed)) = seen.get_mut(&message) {
            if now.duration_since(*last) < WARN_RATE_WINDOW {
                *suppressed += 1;
                return None;
            }
            let count = *suppressed;
            *last = now;
            *suppressed = 0;
            return Some(if count > 0 {
                format!("{message} (suppressed {count} similar warnings in the last 10s)")
            } else {
                message
            });
        }
        if seen.len() >= WARN_RATE_CAPACITY {
            seen.retain(|_, (last, _)| now.duration_since(*last) < WARN_RATE_WINDOW);
            if seen.len() >= WARN_RATE_CAPACITY {
                // Distinct-message flood: emit unrated rather
                // than grow the table without bound.
                return Some(message);
            }
        }
        seen.insert(message.clone(), (now, 0));
        Some(message)
    }

    fn format(&self, level: Level, message: &str, at: u64) -> String {
        if self.timestamp {
            format!("{} {} {}", format_timestamp(at), level.name(), message)
        } else if self.to_file {
            format!("{} {}", level.name(), message)
        } else {
            // Console short prefix upstream is elapsed-based; we use
            // UTC time-of-day (deviation, see module docs).
            format!("{} {} {}", format_time_of_day(at), level.name(), message)
        }
    }

    /// Entries at or below `max_level` emitted at/after `since`
    /// (unix seconds), oldest first. Backs clash_api `/logs`.
    pub fn entries_since(&self, max_level: Level, since: u64) -> Vec<LogEntry> {
        self.ring
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.level <= max_level && e.at >= since)
            .cloned()
            .collect()
    }

    /// Drop buffered entries (libbox `CommandClient.ClearLogs`).
    pub fn clear(&self) {
        self.ring.lock().unwrap().clear();
    }

    pub fn entries(&self) -> Vec<LogEntry> {
        self.ring.lock().unwrap().iter().cloned().collect()
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn format_timestamp(unix: u64) -> String {
    let (y, mo, d) = civil_from_days((unix / 86_400) as i64);
    format!("+0000 {y:04}-{mo:02}-{d:02} {}", format_time_of_day(unix))
}

fn format_time_of_day(unix: u64) -> String {
    let secs = unix % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_filtering_and_parse() {
        let logger = Logger::capture(Level::Warn);
        logger.log(Level::Info, "hidden");
        logger.log(Level::Error, "shown");
        logger.log(Level::Warn, "also shown");
        let entries = logger.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].message, "shown");
        assert_eq!(Level::parse("warning"), Some(Level::Warn));
        assert_eq!(Level::parse("bogus"), None);
    }

    #[test]
    fn identical_warns_are_rate_limited_but_errors_are_not() {
        let logger = Logger::capture(Level::Trace);
        for _ in 0..5 {
            logger.log(Level::Warn, "dns hijack exchange timeout");
        }
        logger.log(Level::Warn, "a different warning");
        for _ in 0..3 {
            logger.log(Level::Error, "boom");
        }
        for _ in 0..2 {
            logger.log(Level::Info, "started");
        }
        let entries = logger.entries();
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.message == "dns hijack exchange timeout")
                .count(),
            1
        );
        assert_eq!(
            entries.iter().filter(|e| e.level == Level::Error).count(),
            3
        );
        assert_eq!(entries.iter().filter(|e| e.level == Level::Info).count(), 2);
        assert_eq!(entries.len(), 1 + 1 + 3 + 2);
    }

    #[test]
    fn disabled_suppresses_all() {
        let logger = Logger::new(true, Some("trace"), Some("stderr"), false).unwrap();
        logger.log(Level::Panic, "nope");
        assert!(logger.entries().is_empty());
    }

    #[test]
    fn timestamp_format() {
        // 2026-12-16 00:00:00 UTC
        assert_eq!(format_timestamp(1_797_379_200), "+0000 2026-12-16 00:00:00");
    }
}
