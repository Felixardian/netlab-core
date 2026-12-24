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
//! The observable subscription is a push channel (capacity 128,
//! observable.go) plus a bounded ring for saved-lines readers.
//! Internal call sites carry the upstream logger tag: a
//! per-instance tag (`inbound/<type>[<tag>]` and friends, see
//! `instance_log_tag`) for instance-owned loggers, the
//! subsystem tag (`router`, `dns`, `cache-file`, ...) for
//! manager-owned ones, plus connection ids on connection
//! logs. Full timestamps use local time on unix; other
//! platforms fall back to UTC.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// Per-instance logger tag (box.go logFactory.NewLogger):
/// `inbound/<type>[<tag>]`, `outbound/<type>[<tag>]`,
/// `endpoint/<type>[<tag>]`, `service/<type>[<tag>]`,
/// `dns/<type>[<tag>]`, `provider/<type>[<tag>]`,
/// `certificate-provider/<type>[<tag>]`.
pub fn instance_log_tag(category: &str, type_name: &str, tag: &str) -> String {
    format!("{category}/{type_name}[{tag}]")
}

/// Host log callback (libbox `CommandClientHandler.WriteLogs`).
pub type LogSink = Arc<dyn Fn(Level, &str) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub level: Level,
    pub message: String,
    /// Unix seconds when emitted.
    pub at: u64,
    /// Logger tag (log.NewLogger(tag)); empty = untagged.
    pub tag: String,
    /// Connection id + creation time (log ID in context).
    pub id: Option<(u32, Instant)>,
}

impl LogEntry {
    /// format.go FormatSimple: "[id duration] tag: message"
    /// (the observable/clash payload shape).
    pub fn payload(&self) -> String {
        let mut out = String::new();
        if let Some((id, created)) = self.id {
            out.push_str(&format!("[{id} {}] ", format_duration(created.elapsed())));
        }
        if !self.tag.is_empty() {
            out.push_str(&self.tag);
            out.push_str(": ");
        }
        out.push_str(&self.message);
        out
    }
}

/// format.go writeDuration (including its seconds-fraction
/// quirk: Seconds()*100%100 is always 0).
pub fn format_duration(duration: std::time::Duration) -> String {
    if duration < std::time::Duration::from_secs(1) {
        format!("{}ms", duration.as_millis())
    } else if duration < std::time::Duration::from_secs(60) {
        format!("{}.0s", duration.as_secs())
    } else {
        format!("{}m{}s", duration.as_secs() / 60, duration.as_secs() % 60)
    }
}

/// format.go colorForID.
fn color_for_id(value: u32) -> u8 {
    let mut color = (value % 256) as u16 % 215;
    let mut row = color / 36;
    let mut column = color % 36;
    let r = (row * 51) as f32;
    let g = (column / 6 * 51) as f32;
    let b = ((column % 6) * 51) as f32;
    let luma = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    if luma < 60.0 {
        row = 5 - row;
        column = 35 - column;
        color = row * 36 + column;
    }
    (color + 16) as u8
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
    /// needObservable, platform writers always receive. Atomic
    /// so a host surface (ffi service.logs, E23) can enable the
    /// ring after construction.
    observable: AtomicBool,
    /// Formatter BaseTime: console prefix is elapsed seconds.
    base: Instant,
    /// Entries logged before `start()` queue as pending upstream
    /// (observable.go), flushed in order at start. Panic/fatal
    /// bypass the queue.
    started: Mutex<bool>,
    /// Bounded like the ring (E23): a logger that is never
    /// started must not accumulate entries without limit;
    /// oldest drop first.
    pending: Mutex<VecDeque<LogEntry>>,
    /// observable.go subscriber channel (capacity 128); slow
    /// subscribers lag and drop, matching the non-blocking
    /// upstream send.
    subscribers: tokio::sync::broadcast::Sender<LogEntry>,
    /// Repeated-warning limiter (explicit resource-policy
    /// deviation from official, which emits every warning:
    /// a failing DNS server or dead node otherwise floods
    /// the ring/console/host sink with the identical line
    /// per connection attempt, evicting every other entry).
    warn_limiter: Mutex<WarnLimiter>,
}

/// Identical (tag, message) warnings allowed per window
/// before repeats are suppressed and counted; the next
/// warning after the window carries the suppressed count.
/// Other levels are never limited.
const WARN_BURST: u32 = 5;
const WARN_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// Bound on tracked warning keys; expired keys are pruned
/// first, then the oldest window, so a flood of distinct
/// messages cannot grow the map without limit.
const WARN_KEYS_MAX: usize = 256;

#[derive(Default)]
struct WarnLimiter {
    windows: HashMap<(String, String), WarnWindow>,
}

struct WarnWindow {
    started: Instant,
    emitted: u32,
    suppressed: u64,
}

impl WarnLimiter {
    /// `None` = suppress this repeat. `Some(suffix)` = emit,
    /// appending the suffix (empty unless repeats were
    /// suppressed in the previous window).
    fn admit(&mut self, tag: &str, message: &str, now: Instant) -> Option<String> {
        let key = (tag.to_string(), message.to_string());
        if let Some(window) = self.windows.get_mut(&key) {
            if now.duration_since(window.started) < WARN_WINDOW {
                if window.emitted < WARN_BURST {
                    window.emitted += 1;
                    return Some(String::new());
                }
                window.suppressed += 1;
                return None;
            }
            let suppressed = window.suppressed;
            *window = WarnWindow {
                started: now,
                emitted: 1,
                suppressed: 0,
            };
            return Some(if suppressed > 0 {
                format!(" (suppressed {suppressed} identical warnings in the last 60s)")
            } else {
                String::new()
            });
        }
        if self.windows.len() >= WARN_KEYS_MAX {
            self.windows
                .retain(|_, w| now.duration_since(w.started) < WARN_WINDOW);
            if self.windows.len() >= WARN_KEYS_MAX {
                if let Some(oldest) = self
                    .windows
                    .iter()
                    .min_by_key(|(_, w)| w.started)
                    .map(|(k, _)| k.clone())
                {
                    self.windows.remove(&oldest);
                }
            }
        }
        self.windows.insert(
            key,
            WarnWindow {
                started: now,
                emitted: 1,
                suppressed: 0,
            },
        );
        Some(String::new())
    }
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
                observable: AtomicBool::new(false),
                base: Instant::now(),
                started: Mutex::new(true),
                pending: Mutex::new(VecDeque::new()),
                subscribers: tokio::sync::broadcast::channel(128).0,
                warn_limiter: Mutex::new(WarnLimiter::default()),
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
            observable: AtomicBool::new(observable),
            base: Instant::now(),
            started: Mutex::new(false),
            pending: Mutex::new(VecDeque::new()),
            subscribers: tokio::sync::broadcast::channel(128).0,
            warn_limiter: Mutex::new(WarnLimiter::default()),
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
        for entry in pending {
            self.output(&entry);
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
            observable: AtomicBool::new(true),
            base: Instant::now(),
            started: Mutex::new(true),
            pending: Mutex::new(VecDeque::new()),
            subscribers: tokio::sync::broadcast::channel(128).0,
            warn_limiter: Mutex::new(WarnLimiter::default()),
        }
    }

    /// observable.go Subscribe: live entries only.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<LogEntry> {
        self.subscribers.subscribe()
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

    /// True when an entry at `level` would go anywhere:
    /// console/file (level-filtered), the observable ring,
    /// or the host sink (both unfiltered upstream). Lazy
    /// log call sites check this BEFORE formatting, so a
    /// filtered-out debug line costs no `format!` at all.
    pub fn would_log(&self, level: Level) -> bool {
        !self.disabled
            && (level <= self.level
                || self.observable.load(Ordering::SeqCst)
                || self.host_sink.lock().unwrap().is_some())
    }

    /// Filter first, format only when the entry will be
    /// emitted somewhere (see `would_log`).
    pub fn log_lazy(&self, level: Level, message: impl FnOnce() -> String) {
        if self.would_log(level) {
            self.log_entry(level, "", None, message());
        }
    }

    /// Tagged `log_lazy`.
    pub fn log_tagged_lazy(&self, level: Level, tag: &str, message: impl FnOnce() -> String) {
        if self.would_log(level) {
            self.log_entry(level, tag, None, message());
        }
    }

    pub fn log(&self, level: Level, message: impl Into<String>) {
        self.log_entry(level, "", None, message.into());
    }

    /// Logger with a tag (logFactory.NewLogger(tag)).
    pub fn log_tagged(&self, level: Level, tag: &str, message: impl Into<String>) {
        self.log_entry(level, tag, None, message.into());
    }

    /// Tagged log carrying a connection id (context ID).
    pub fn log_with_id(
        &self,
        level: Level,
        tag: &str,
        id: u32,
        created: Instant,
        message: impl Into<String>,
    ) {
        self.log_entry(level, tag, Some((id, created)), message.into());
    }

    fn log_entry(&self, level: Level, tag: &str, id: Option<(u32, Instant)>, mut message: String) {
        // observableLogger.Log: entries above the configured level
        // still reach platform writers and observable subscribers;
        // only the console/file writer is level-filtered (output).
        if !self.would_log(level) {
            return;
        }
        if level == Level::Warn {
            match self
                .warn_limiter
                .lock()
                .unwrap()
                .admit(tag, &message, Instant::now())
            {
                Some(suffix) => message.push_str(&suffix),
                None => return,
            }
        }
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = LogEntry {
            level,
            message,
            at,
            tag: tag.to_string(),
            id,
        };
        if level != Level::Fatal && level != Level::Panic && !*self.started.lock().unwrap() {
            let mut pending = self.pending.lock().unwrap();
            if pending.len() >= RING_CAPACITY {
                pending.pop_front();
            }
            pending.push_back(entry);
            return;
        }
        self.output(&entry);
    }

    /// observable.go output(): console/file first (panic panics,
    /// fatal exits 1, both only when level-filtered in), then
    /// observable ring, then platform (host) writer.
    fn output(&self, entry: &LogEntry) {
        let level = entry.level;
        // Formatted at most once, shared by console/file and
        // the host sink below.
        let mut formatted: Option<String> = None;
        if level <= self.level {
            let line = self.format(entry);
            formatted = Some(line.clone());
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
        if self.observable.load(Ordering::SeqCst) {
            let mut ring = self.ring.lock().unwrap();
            if ring.len() >= RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(entry.clone());
            drop(ring);
            let _ = self.subscribers.send(entry.clone());
        }
        if let Some(sink) = self.host_sink.lock().unwrap().clone() {
            // Platform formatter: same prefix, no line break; the
            // host callback receives the formatted line upstream
            // (libbox WriteMessage), level passed separately here.
            let line = formatted.unwrap_or_else(|| self.format(entry));
            sink(level, &line);
        }
    }

    /// format.go writePrefix: uppercase label, aurora colors on
    /// console (disabled for file output), elapsed-seconds
    /// bracket by default, full local timestamp when configured,
    /// no prefix timestamp for file output without `timestamp`.
    fn format(&self, entry: &LogEntry) -> String {
        let (level, message, at) = (entry.level, entry.message.as_str(), entry.at);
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
        let prefix = if self.timestamp {
            format!("{} {} ", format_timestamp(at), label)
        } else if self.to_file {
            format!("{} ", label)
        } else {
            format!("{}[{:04}] ", label, self.base.elapsed().as_secs())
        };
        // format.go Format: id prefix (colored on console),
        // then "tag: ".
        let mut out = prefix;
        if let Some((id, created)) = entry.id {
            if self.to_file {
                out.push_str(&format!("[{id} {}] ", format_duration(created.elapsed())));
            } else {
                out.push_str(&format!(
                    "[\x1b[38;5;{}m{id}\x1b[0m {}] ",
                    color_for_id(id),
                    format_duration(created.elapsed())
                ));
            }
        }
        if !entry.tag.is_empty() {
            out.push_str(&entry.tag);
            out.push_str(": ");
        }
        out.push_str(message);
        out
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

    /// Enable the observable ring/subscribers after
    /// construction (ffi host log surface, E23). Entries
    /// logged before enabling are not retroactively
    /// recorded.
    pub fn set_observable(&self, observable: bool) {
        self.observable.store(observable, Ordering::SeqCst);
    }

    /// Drop buffered entries (libbox `CommandClient.ClearLogs`),
    /// including pre-start pending entries (E23: clear used
    /// to leave pending behind, so cleared logs reappeared
    /// at start).
    pub fn clear(&self) {
        self.ring.lock().unwrap().clear();
        self.pending.lock().unwrap().clear();
        self.warn_limiter.lock().unwrap().windows.clear();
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
    fn identical_warns_within_burst_are_not_rate_limited() {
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
    fn identical_warn_flood_is_rate_limited() {
        let logger = Logger::capture(Level::Trace);
        for _ in 0..50 {
            logger.log(Level::Warn, "dns exchange timeout");
        }
        logger.log_tagged(Level::Warn, "dns", "dns exchange timeout");
        for _ in 0..20 {
            logger.log(Level::Error, "boom");
        }
        let entries = logger.entries();
        // Burst of identical untagged warns, the tagged one
        // is a distinct key, errors are never limited.
        assert_eq!(
            entries.iter().filter(|e| e.level == Level::Warn).count(),
            WARN_BURST as usize + 1
        );
        assert_eq!(
            entries.iter().filter(|e| e.level == Level::Error).count(),
            20
        );
        // After the window the next identical warning is
        // emitted with the suppressed count appended.
        let mut limiter = WarnLimiter::default();
        let start = Instant::now();
        for _ in 0..WARN_BURST {
            assert_eq!(limiter.admit("", "x", start).as_deref(), Some(""));
        }
        assert!(limiter.admit("", "x", start).is_none());
        assert!(limiter.admit("", "x", start).is_none());
        let suffix = limiter
            .admit("", "x", start + WARN_WINDOW)
            .expect("warning after window emitted");
        assert!(suffix.contains("suppressed 2"), "{suffix}");
    }

    #[test]
    fn lazy_log_formats_only_when_emitted() {
        // Level warn, no observable, no host sink: a debug
        // entry goes nowhere, so the closure must not run.
        let logger = Logger::new(false, Some("warn"), Some("stderr"), false, false).unwrap();
        logger.start().unwrap();
        let formatted = std::cell::Cell::new(false);
        logger.log_tagged_lazy(Level::Debug, "dns", || {
            formatted.set(true);
            "expensive".to_string()
        });
        assert!(!formatted.get(), "filtered debug must not format");
        assert!(!logger.would_log(Level::Debug));
        assert!(logger.would_log(Level::Warn));
        // Observable ring receives above-level entries
        // upstream, so formatting is required there.
        logger.set_observable(true);
        assert!(logger.would_log(Level::Debug));
        logger.log_tagged_lazy(Level::Debug, "dns", || {
            formatted.set(true);
            "expensive".to_string()
        });
        assert!(formatted.get());
        assert_eq!(logger.entries().len(), 1);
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
    fn pending_is_bounded_and_clear_drops_it() {
        // E23: pre-start pending grew without bound, and
        // clear() left it behind to reappear at start.
        let path = std::env::temp_dir().join(format!(
            "sing-box-log-pending-test-{}.log",
            std::process::id()
        ));
        let logger = Logger::new(false, None, Some(path.to_str().unwrap()), false, true).unwrap();
        for i in 0..(RING_CAPACITY + 76) {
            logger.log(Level::Info, format!("msg-{i}"));
        }
        logger.start().unwrap();
        let entries = logger.entries();
        assert_eq!(entries.len(), RING_CAPACITY);
        assert_eq!(entries[0].message, "msg-76", "oldest pending drops first");

        let logger = Logger::new(false, None, Some(path.to_str().unwrap()), false, true).unwrap();
        logger.log(Level::Info, "cleared before start");
        logger.clear();
        logger.start().unwrap();
        assert!(logger.entries().is_empty(), "clear must drop pending too");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn console_format_is_uppercase_colored_elapsed() {
        let logger = Logger::capture(Level::Trace);
        let line = logger.format(&LogEntry {
            level: Level::Info,
            message: "hello".into(),
            at: 0,
            tag: String::new(),
            id: None,
        });
        assert_eq!(line, "\x1b[36mINFO\x1b[0m[0000] hello");
    }

    #[test]
    fn tagged_id_payload_and_push_subscription() {
        let logger = Logger::capture(Level::Trace);
        let mut subscription = logger.subscribe();
        logger.log_tagged(Level::Info, "dns", "exchange failed");
        logger.log_with_id(
            Level::Info,
            "inbound/socks[in]",
            7,
            Instant::now(),
            "inbound connection to example.com:443",
        );
        let first = subscription.try_recv().unwrap();
        assert_eq!(first.payload(), "dns: exchange failed");
        let second = subscription.try_recv().unwrap();
        assert!(second.payload().starts_with("[7 "), "{}", second.payload());
        assert!(second
            .payload()
            .ends_with("] inbound/socks[in]: inbound connection to example.com:443"));
        // format.go writeDuration shapes.
        assert_eq!(
            format_duration(std::time::Duration::from_millis(12)),
            "12ms"
        );
        assert_eq!(
            format_duration(std::time::Duration::from_millis(1500)),
            "1.0s"
        );
        assert_eq!(format_duration(std::time::Duration::from_secs(125)), "2m5s");
    }

    #[test]
    fn instance_log_tag_shape() {
        assert_eq!(
            instance_log_tag("inbound", "socks", "in"),
            "inbound/socks[in]"
        );
        assert_eq!(instance_log_tag("dns", "https", "doh"), "dns/https[doh]");
    }

    #[test]
    fn timestamp_format() {
        // Local-time rendering: shape is "-0700 2006-01-02 15:04:05".
        let text = format_timestamp(1_797_379_200);
        assert_eq!(text.len(), 25, "{text}");
        assert!(text.as_bytes()[0] == b'+' || text.as_bytes()[0] == b'-');
    }
}
