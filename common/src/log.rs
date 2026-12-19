//! Structured logging (official: `log/` package — `log/level.go`
//! levels, `log/log.go` factory construction from LogOptions,
//! `log/observable.go` subscription used by clash_api `/logs`).
//!
//! Semantics reproduced:
//! - Levels panic < fatal < error < warn < info < debug < trace;
//!   a message is emitted when its level <= configured level.
//! - Empty configured level means info (`log/log.go` New).
//! - `disabled` suppresses everything (NOP factory upstream).
//! - `output`: "" / "stderr" -> stderr, "stdout" -> stdout, any
//!   other value is a file path appended to.
//! - `timestamp`: full timestamp prefix; without it, console output
//!   carries a short time prefix and file output none upstream
//!   (`DisableTimestamp: !Timestamp && logFilePath != ""`).
//!
//! Deviations: no per-connection context ids/tags on internal call
//! sites yet, and the observable subscription is a bounded
//! in-memory ring the clash API polls instead of a push channel.
//! Full timestamps use local time on unix; other platforms fall
//! back to UTC.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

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
    /// `output` unset: stderr, unless a platform (host) writer is
    /// attached, in which case upstream's DefaultWriter is
    /// io.Discard (box.go) and only the platform writer receives.
    DefaultStderr,
    Stderr,
    Stdout,
    /// File output, opened at `start()` (observable.go Start),
    /// not at construction.
    FilePath(String),
    File(std::fs::File),
    /// Open failed at start: upstream keeps io.Discard.
    Discard,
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
    /// Observable ring enabled (clash_api external_controller or
    /// the api service); upstream only emits to subscribers when
    /// needObservable, platform writers always receive.
    observable: bool,
    /// Formatter BaseTime: console prefix is elapsed seconds.
    base: Instant,
    /// Entries logged before `start()` queue as pending upstream
    /// (observable.go), flushed in order at start. Panic/fatal
    /// bypass the queue.
    started: Mutex<bool>,
    pending: Mutex<Vec<(Level, String, u64)>>,
}

const RING_CAPACITY: usize = 1024;

impl Logger {
    /// Build from parsed `log` options (official `log/log.go` New).
    /// `disabled` returns the NOP factory: level/output are not
    /// parsed or opened at all. `output` other than
    /// ""/stderr/stdout is a file path opened at `start()`.
    /// `observable` mirrors box.go: clash_api with an external
    /// controller (the api service also reads the ring here).
    pub fn new(
        disabled: bool,
        level: Option<&str>,
        output: Option<&str>,
        timestamp: bool,
        observable: bool,
    ) -> Result<Logger, String> {
        if disabled {
            // nop.go: Level() reports trace, everything is dropped.
            return Ok(Logger {
                level: Level::Trace,
                disabled: true,
                timestamp: false,
                to_file: false,
                sink: Mutex::new(Sink::Capture),
                ring: Mutex::new(VecDeque::new()),
                host_sink: Mutex::new(None),
                observable: false,
                base: Instant::now(),
                started: Mutex::new(true),
                pending: Mutex::new(Vec::new()),
            });
        }
        let level = match level {
            None | Some("") => Level::Info,
            Some(name) => Level::parse(name)
                .ok_or_else(|| format!("parse log level: unknown log level: {name}"))?,
        };
        let (sink, to_file) = match output {
            None | Some("") => (Sink::DefaultStderr, false),
            Some("stderr") => (Sink::Stderr, false),
            Some("stdout") => (Sink::Stdout, false),
            Some(path) => (Sink::FilePath(path.to_string()), true),
        };
        Ok(Logger {
            level,
            disabled: false,
            timestamp,
            to_file,
            sink: Mutex::new(sink),
            ring: Mutex::new(VecDeque::new()),
            host_sink: Mutex::new(None),
            observable,
            base: Instant::now(),
            started: Mutex::new(false),
            pending: Mutex::new(Vec::new()),
        })
    }

    /// observable.go Start: open the log file (append/create) and
    /// flush pending entries in order. Open failure keeps
    /// io.Discard for console, still flushes to
    /// observable/platform, and returns the error.
    pub fn start(&self) -> Result<(), String> {
        let mut error = None;
        {
            let mut sink = self.sink.lock().unwrap();
            if let Sink::FilePath(path) = &*sink {
                let path = path.clone();
                match std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                {
                    Ok(file) => *sink = Sink::File(file),
                    Err(e) => {
                        *sink = Sink::Discard;
                        error = Some(format!("open log output {path}: {e}"));
                    }
                }
            }
        }
        let pending = {
            let mut started = self.started.lock().unwrap();
            if *started {
                return match error {
                    Some(e) => Err(e),
                    None => Ok(()),
                };
            }
            *started = true;
            std::mem::take(&mut *self.pending.lock().unwrap())
        };
        for (level, message, at) in pending {
            self.output(level, &message, at);
        }
        match error {
            Some(e) => Err(e),
            None => Ok(()),
        }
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
            observable: true,
            base: Instant::now(),
            started: Mutex::new(true),
            pending: Mutex::new(Vec::new()),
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
        if self.disabled {
            return;
        }
        // observableLogger.Log: entries above the configured level
        // still reach platform writers and observable subscribers;
        // only the console/file writer is level-filtered (output).
        let host = self.host_sink.lock().unwrap().clone();
        if level > self.level && host.is_none() && !self.observable {
            return;
        }
        let message = message.into();
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if level != Level::Fatal && level != Level::Panic && !*self.started.lock().unwrap() {
            self.pending.lock().unwrap().push((level, message, at));
            return;
        }
        self.output(level, &message, at);
    }

    /// observable.go output(): console/file first (panic panics,
    /// fatal exits 1, both only when level-filtered in), then
    /// observable ring, then platform (host) writer.
    fn output(&self, level: Level, message: &str, at: u64) {
        if level <= self.level {
            let line = self.format(level, message, at);
            let mut sink = self.sink.lock().unwrap();
            match &mut *sink {
                Sink::DefaultStderr => {
                    // Platform writer attached: DefaultWriter is
                    // io.Discard upstream, no stderr double-write.
                    if self.host_sink.lock().unwrap().is_none() {
                        let _ = writeln!(std::io::stderr(), "{line}");
                    }
                }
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
                Sink::FilePath(_) | Sink::Discard | Sink::Capture => {}
            }
            drop(sink);
            if level == Level::Panic {
                panic!("{line}");
            }
            if level == Level::Fatal {
                std::process::exit(1);
            }
        }
        if self.observable {
            let mut ring = self.ring.lock().unwrap();
            if ring.len() >= RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(LogEntry {
                level,
                message: message.to_string(),
                at,
            });
        }
        if let Some(sink) = self.host_sink.lock().unwrap().clone() {
            // Platform formatter: same prefix, no line break; the
            // host callback receives the formatted line upstream
            // (libbox WriteMessage), level passed separately here.
            sink(level, &self.format(level, message, at));
        }
    }

    /// format.go writePrefix: uppercase label, aurora colors on
    /// console (disabled for file output), elapsed-seconds
    /// bracket by default, full local timestamp when configured,
    /// no prefix timestamp for file output without `timestamp`.
    fn format(&self, level: Level, message: &str, at: u64) -> String {
        let label = level.name().to_ascii_uppercase();
        let label = if self.to_file {
            label
        } else {
            let code = match level {
                Level::Debug | Level::Trace => 37,
                Level::Info => 36,
                Level::Warn => 33,
                Level::Error | Level::Fatal | Level::Panic => 31,
            };
            format!("\x1b[{code}m{label}\x1b[0m")
        };
        if self.timestamp {
            format!("{} {} {}", format_timestamp(at), label, message)
        } else if self.to_file {
            format!("{} {}", label, message)
        } else {
            format!(
                "{}[{:04}] {}",
                label,
                self.base.elapsed().as_secs(),
                message
            )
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

/// format.go FullTimestamp: "-0700 2006-01-02 15:04:05" in
/// local time. Unix uses localtime_r; other platforms UTC.
fn format_timestamp(unix: u64) -> String {
    #[cfg(unix)]
    {
        let time = unix as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if !unsafe { libc::localtime_r(&time, &mut tm) }.is_null() {
            let offset = tm.tm_gmtoff;
            let sign = if offset < 0 { '-' } else { '+' };
            let offset = offset.abs();
            return format!(
                "{sign}{:02}{:02} {:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                offset / 3600,
                (offset % 3600) / 60,
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec
            );
        }
    }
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
        // Observable subscribers receive above-level entries
        // upstream; only console/file output is filtered.
        let logger = Logger::capture(Level::Warn);
        logger.log(Level::Info, "observable only");
        logger.log(Level::Error, "shown");
        logger.log(Level::Warn, "also shown");
        let entries = logger.entries();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].message, "shown");
        assert_eq!(logger.entries_since(Level::Warn, 0).len(), 2);
        assert_eq!(Level::parse("warning"), Some(Level::Warn));
        assert_eq!(Level::parse("bogus"), None);
    }

    #[test]
    fn identical_warns_are_not_rate_limited() {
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
            5
        );
        assert_eq!(
            entries.iter().filter(|e| e.level == Level::Error).count(),
            3
        );
        assert_eq!(entries.iter().filter(|e| e.level == Level::Info).count(), 2);
        assert_eq!(entries.len(), 5 + 1 + 3 + 2);
    }

    #[test]
    fn disabled_suppresses_all() {
        // NOP factory: bad level and unwritable output are not
        // parsed/opened, panic does not panic, level() is trace.
        let logger = Logger::new(
            true,
            Some("bogus"),
            Some("/nonexistent-dir/x.log"),
            false,
            true,
        )
        .unwrap();
        assert_eq!(logger.level(), Level::Trace);
        logger.log(Level::Panic, "nope");
        assert!(logger.entries().is_empty());
    }

    #[test]
    fn default_level_is_info_and_pending_flushes_at_start() {
        let logger = Logger::new(false, None, Some("stderr"), false, true).unwrap();
        assert_eq!(logger.level(), Level::Info);
        logger.log(Level::Info, "pending");
        assert!(logger.entries().is_empty());
        logger.start().unwrap();
        assert_eq!(logger.entries().len(), 1);
        assert_eq!(logger.entries()[0].message, "pending");
    }

    #[test]
    fn console_format_is_uppercase_colored_elapsed() {
        let logger = Logger::capture(Level::Trace);
        let line = logger.format(Level::Info, "hello", 0);
        assert_eq!(line, "\x1b[36mINFO\x1b[0m[0000] hello");
    }

    #[test]
    fn timestamp_format() {
        // Local-time rendering: shape is "-0700 2006-01-02 15:04:05".
        let text = format_timestamp(1_797_379_200);
        assert_eq!(text.len(), 25, "{text}");
        assert!(text.as_bytes()[0] == b'+' || text.as_bytes()[0] == b'-');
    }
}
