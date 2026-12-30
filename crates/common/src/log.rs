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
//!
//! Resource boundedness (batch 4, explicit deviation from
//! official, which bounds none of this): one entry (tag +
//! message, truncation marker included) is capped at 16KiB
//! at the `log_entry` entrance, before the warn limiter, so
//! a flood of huge distinct messages cannot grow the warn
//! key map, the ring, a file, or a host callback payload
//! without limit. The ring keeps at most 8192 entries /
//! 4MiB (dual ledger: count and accounted bytes), of which
//! 1024 entries / 1MiB are reserved for warn-and-above:
//! low levels (info/debug/trace) may only evict low levels
//! and may never encroach on the reserve, while
//! warn/error/fatal/panic may use the whole ring and evict
//! the oldest low entry first, then the oldest high entry.
//! Pre-start pending is capped at 1024 entries / 512KiB
//! with the same low/high eviction rule (no reserve).
//! File output rotates at 4MiB keeping 3 files total
//! (`path`, `path.1`, `path.2`; 12MiB), including a
//! pre-existing oversize file at `start()`. Every drop /
//! truncation / suppression / file error / broadcast lag
//! is counted in `LogStats` (never reported through the
//! log itself, which would recurse); `clear()` empties
//! the queues but never the counters. All caps are
//! internal constants, not configuration keys.
//! Internal call sites carry the upstream logger tag: a
//! per-instance tag (`inbound/<type>[<tag>]` and friends, see
//! `instance_log_tag`) for instance-owned loggers, the
//! subsystem tag (`router`, `dns`, `cache-file`, ...) for
//! manager-owned ones, plus connection ids on connection
//! logs. Full timestamps use local time on unix; other
//! platforms fall back to UTC.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// Hard cap on one entry's tag + message bytes, truncation
/// marker included (batch 4).
pub const LOG_ENTRY_MAX_BYTES: usize = 16 * 1024;
/// Ring dual-ledger caps: entry count and accounted bytes.
pub const LOG_RING_MAX_ENTRIES: usize = 8192;
pub const LOG_RING_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Ring partition reserved for warn-and-above (dual ledger).
pub const LOG_RING_RESERVED_ENTRIES: usize = 1024;
pub const LOG_RING_RESERVED_BYTES: usize = 1024 * 1024;
/// Pre-start pending dual-ledger caps.
pub const LOG_PENDING_MAX_ENTRIES: usize = 1024;
pub const LOG_PENDING_MAX_BYTES: usize = 512 * 1024;
/// Observable broadcast capacity (observable.go), unchanged.
pub const LOG_BROADCAST_CAPACITY: usize = 128;
/// File rotation: one file, files kept in total (current
/// plus `.1`/`.2`), so the on-disk bound is 12MiB.
const LOG_FILE_MAX_BYTES: u64 = 4 * 1024 * 1024;
const LOG_FILE_KEEP: usize = 3;
const TRUNCATED_MARKER: &str = "[truncated]";
/// Per-entry accounted overhead in the byte ledger (queue
/// node, `LogEntry` struct, allocation slack): the ledger
/// is an upper-bound estimate, not payload bytes alone.
const LOG_ENTRY_OVERHEAD_BYTES: usize = 64;

/// Boundedness counters + live queue depths (`service.logs`
/// metadata / `service.memoryStats` `logBounded`). Counters
/// are monotonic for the logger's lifetime: `clear()` does
/// not reset them, so a host can diff two snapshots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogStats {
    /// Entries truncated to `LOG_ENTRY_MAX_BYTES`.
    pub truncated: u64,
    /// Ring entries evicted (or low entries dropped because
    /// only reserved/high space remained).
    pub ring_evicted: u64,
    /// Pending entries evicted/dropped before `start()`.
    pub pending_evicted: u64,
    /// Identical warnings suppressed by the warn limiter.
    pub warn_suppressed_total: u64,
    /// Log-file open/rotate/write/flush failures.
    pub file_write_errors: u64,
    /// Broadcast entries skipped by lagging subscribers,
    /// accumulated from `RecvError::Lagged(n)` reports.
    pub broadcast_lagged: u64,
    pub ring_entries: usize,
    pub ring_bytes: usize,
    pub pending_entries: usize,
    pub pending_bytes: usize,
}

#[derive(Default)]
struct LogCounters {
    truncated: AtomicU64,
    ring_evicted: AtomicU64,
    pending_evicted: AtomicU64,
    warn_suppressed_total: AtomicU64,
    file_write_errors: AtomicU64,
    broadcast_lagged: AtomicU64,
}

fn entry_accounted_bytes(entry: &LogEntry) -> usize {
    LOG_ENTRY_OVERHEAD_BYTES + entry.tag.len() + entry.message.len()
}

/// Warn-and-above lives in the protected partition.
fn is_high_level(level: Level) -> bool {
    level <= Level::Warn
}

struct QueuedEntry {
    seq: u64,
    bytes: usize,
    entry: LogEntry,
}

/// Dual-ledger (count + bytes) bounded queue split into
/// low (info/debug/trace) and high (warn-and-above)
/// partitions, merged back in insertion order on read.
/// Keeping the partitions separate makes eviction O(1)
/// instead of scanning past protected entries on every
/// insert during a low-level flood.
struct LogQueue {
    low: VecDeque<QueuedEntry>,
    high: VecDeque<QueuedEntry>,
    low_bytes: usize,
    high_bytes: usize,
    next_seq: u64,
    max_entries: usize,
    max_bytes: usize,
    reserved_entries: usize,
    reserved_bytes: usize,
}

impl LogQueue {
    fn new(
        max_entries: usize,
        max_bytes: usize,
        reserved_entries: usize,
        reserved_bytes: usize,
    ) -> LogQueue {
        LogQueue {
            low: VecDeque::new(),
            high: VecDeque::new(),
            low_bytes: 0,
            high_bytes: 0,
            next_seq: 0,
            max_entries,
            max_bytes,
            reserved_entries,
            reserved_bytes,
        }
    }

    fn ring() -> LogQueue {
        LogQueue::new(
            LOG_RING_MAX_ENTRIES,
            LOG_RING_MAX_BYTES,
            LOG_RING_RESERVED_ENTRIES,
            LOG_RING_RESERVED_BYTES,
        )
    }

    fn pending() -> LogQueue {
        LogQueue::new(LOG_PENDING_MAX_ENTRIES, LOG_PENDING_MAX_BYTES, 0, 0)
    }

    fn len(&self) -> usize {
        self.low.len() + self.high.len()
    }

    fn bytes(&self) -> usize {
        self.low_bytes + self.high_bytes
    }

    fn evict_oldest_low(&mut self) -> bool {
        match self.low.pop_front() {
            Some(evicted) => {
                self.low_bytes -= evicted.bytes;
                true
            }
            None => false,
        }
    }

    fn evict_oldest_high(&mut self) -> bool {
        match self.high.pop_front() {
            Some(evicted) => {
                self.high_bytes -= evicted.bytes;
                true
            }
            None => false,
        }
    }

    /// Insert, evicting per the partition rules; returns
    /// how many entries were lost (evicted plus the
    /// incoming entry itself when it may not displace
    /// protected entries).
    fn push(&mut self, entry: LogEntry) -> u64 {
        let bytes = entry_accounted_bytes(&entry);
        if bytes > self.max_bytes {
            return 1;
        }
        let mut lost = 0u64;
        if is_high_level(entry.level) {
            // High may use the whole queue; sacrifice the
            // oldest low entry first so warn/error history
            // survives a debug flood, then oldest high.
            while self.len() >= self.max_entries || self.bytes() + bytes > self.max_bytes {
                if self.evict_oldest_low() || self.evict_oldest_high() {
                    lost += 1;
                } else {
                    return lost + 1;
                }
            }
        } else {
            // Low is confined to the unreserved partition
            // on both ledgers and to the overall caps, and
            // may only evict low entries. With no low entry
            // to evict the incoming entry is dropped rather
            // than encroaching on the reserve.
            let low_max_entries = self.max_entries - self.reserved_entries;
            let low_max_bytes = self.max_bytes - self.reserved_bytes;
            while self.low.len() >= low_max_entries
                || self.low_bytes + bytes > low_max_bytes
                || self.len() >= self.max_entries
                || self.bytes() + bytes > self.max_bytes
            {
                if self.evict_oldest_low() {
                    lost += 1;
                } else {
                    return lost + 1;
                }
            }
        }
        let queued = QueuedEntry {
            seq: self.next_seq,
            bytes,
            entry,
        };
        self.next_seq += 1;
        if is_high_level(queued.entry.level) {
            self.high_bytes += bytes;
            self.high.push_back(queued);
        } else {
            self.low_bytes += bytes;
            self.low.push_back(queued);
        }
        lost
    }

    fn entries(&self) -> Vec<LogEntry> {
        let mut out = Vec::with_capacity(self.len());
        let mut low = self.low.iter().peekable();
        let mut high = self.high.iter().peekable();
        loop {
            match (low.peek(), high.peek()) {
                (Some(l), Some(h)) => {
                    if l.seq < h.seq {
                        out.push(low.next().unwrap().entry.clone());
                    } else {
                        out.push(high.next().unwrap().entry.clone());
                    }
                }
                (Some(_), None) => out.push(low.next().unwrap().entry.clone()),
                (None, Some(_)) => out.push(high.next().unwrap().entry.clone()),
                (None, None) => break,
            }
        }
        out
    }

    fn drain_entries(&mut self) -> Vec<LogEntry> {
        let entries = self.entries();
        self.clear();
        entries
    }

    fn clear(&mut self) {
        self.low.clear();
        self.high.clear();
        self.low_bytes = 0;
        self.high_bytes = 0;
        self.next_seq = 0;
    }
}

/// Truncate `text` to at most `max_bytes` on a char
/// boundary (never splits a UTF-8 sequence).
fn truncate_to_bytes(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}

/// Cap tag + message at `LOG_ENTRY_MAX_BYTES`, marker
/// included in the budget. The tag counts against the
/// budget; a tag that alone fills it is itself truncated
/// and the message becomes just the marker.
fn truncate_entry(tag: &str, mut message: String) -> (String, String, bool) {
    if tag.len() + message.len() <= LOG_ENTRY_MAX_BYTES {
        return (tag.to_string(), message, false);
    }
    if tag.len() + TRUNCATED_MARKER.len() + 1 > LOG_ENTRY_MAX_BYTES {
        let mut tag = tag.to_string();
        truncate_to_bytes(&mut tag, LOG_ENTRY_MAX_BYTES - TRUNCATED_MARKER.len());
        return (tag, TRUNCATED_MARKER.to_string(), true);
    }
    let budget = LOG_ENTRY_MAX_BYTES - tag.len() - TRUNCATED_MARKER.len() - 1;
    truncate_to_bytes(&mut message, budget);
    message.push(' ');
    message.push_str(TRUNCATED_MARKER);
    (tag.to_string(), message, true)
}

/// Append the warn-limiter suffix, re-capping the entry
/// while keeping the suffix (and its suppressed count)
/// intact at the end. Returns whether this stage
/// truncated.
fn append_warn_suffix(tag: &mut String, message: &mut String, suffix: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    if tag.len() + message.len() + suffix.len() <= LOG_ENTRY_MAX_BYTES {
        message.push_str(suffix);
        return false;
    }
    if let Some(stripped) = message.strip_suffix(TRUNCATED_MARKER) {
        *message = stripped.trim_end().to_string();
    }
    // A tag that alone filled the budget (message was just
    // the marker) must shrink further to keep the suffix
    // inside the cap.
    let tag_budget = LOG_ENTRY_MAX_BYTES.saturating_sub(suffix.len() + TRUNCATED_MARKER.len() + 1);
    truncate_to_bytes(tag, tag_budget);
    let budget =
        LOG_ENTRY_MAX_BYTES.saturating_sub(tag.len() + suffix.len() + TRUNCATED_MARKER.len() + 1);
    truncate_to_bytes(message, budget);
    message.push(' ');
    message.push_str(TRUNCATED_MARKER);
    message.push_str(suffix);
    true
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
    File(FileSink),
    /// Open failed at start: upstream keeps io.Discard.
    Discard,
    /// Test/host capture: entries only land in the ring buffer.
    Capture,
}

/// Open log file with its tracked size for rotation.
/// External appends to the same path are not tracked
/// (residual: the bound assumes this process owns it).
struct FileSink {
    path: String,
    file: std::fs::File,
    size: u64,
}

fn rotated_path(path: &str, index: usize) -> String {
    format!("{path}.{index}")
}

/// Shift `path` -> `path.1` -> `path.2`, dropping the
/// oldest. An oversize file (pre-existing, from before
/// rotation existed or external writes) is removed
/// instead of renamed, so the 12MiB total holds even
/// when the pre-existing main file alone exceeds it.
/// The current file must be closed before calling.
fn rotate_log_files(path: &str) -> std::io::Result<()> {
    let oldest = rotated_path(path, LOG_FILE_KEEP - 1);
    match std::fs::remove_file(&oldest) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    for index in (1..LOG_FILE_KEEP - 1).rev() {
        let from = rotated_path(path, index);
        let to = rotated_path(path, index + 1);
        match std::fs::metadata(&from) {
            Ok(meta) if meta.len() > LOG_FILE_MAX_BYTES => std::fs::remove_file(&from)?,
            Ok(_) => std::fs::rename(&from, &to)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > LOG_FILE_MAX_BYTES => std::fs::remove_file(path),
        Ok(_) => std::fs::rename(path, rotated_path(path, 1)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Open (append/create) the log file at `start()`,
/// rotating first when a pre-existing file is already at
/// or over the cap, and dropping oversize backups so the
/// total bound holds from startup.
fn open_log_file(path: &str) -> std::io::Result<FileSink> {
    for index in 1..LOG_FILE_KEEP {
        let backup = rotated_path(path, index);
        if let Ok(meta) = std::fs::metadata(&backup) {
            if meta.len() > LOG_FILE_MAX_BYTES {
                std::fs::remove_file(&backup)?;
            }
        }
    }
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() && meta.len() >= LOG_FILE_MAX_BYTES {
            rotate_log_files(path)?;
        }
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    let size = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    Ok(FileSink {
        path: path.to_string(),
        file,
        size,
    })
}

pub struct Logger {
    level: Level,
    disabled: bool,
    timestamp: bool,
    to_file: bool,
    sink: Mutex<Sink>,
    ring: Mutex<LogQueue>,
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
    /// Bounded (E23, batch 4 dual ledger): a logger that
    /// is never started must not accumulate entries
    /// without limit.
    pending: Mutex<LogQueue>,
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
    /// Monotonic boundedness counters (batch 4); see
    /// `LogStats`. Never reset by `clear()`.
    counters: LogCounters,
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
                ring: Mutex::new(LogQueue::ring()),
                host_sink: Mutex::new(None),
                observable: AtomicBool::new(false),
                base: Instant::now(),
                started: Mutex::new(true),
                pending: Mutex::new(LogQueue::pending()),
                subscribers: tokio::sync::broadcast::channel(LOG_BROADCAST_CAPACITY).0,
                warn_limiter: Mutex::new(WarnLimiter::default()),
                counters: LogCounters::default(),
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
            ring: Mutex::new(LogQueue::ring()),
            host_sink: Mutex::new(None),
            observable: AtomicBool::new(observable),
            base: Instant::now(),
            started: Mutex::new(false),
            pending: Mutex::new(LogQueue::pending()),
            subscribers: tokio::sync::broadcast::channel(LOG_BROADCAST_CAPACITY).0,
            warn_limiter: Mutex::new(WarnLimiter::default()),
            counters: LogCounters::default(),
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
                // Batch 4: a pre-existing oversize file (or
                // backup) rotates/drops here, before the
                // first append, so the 12MiB total holds.
                match open_log_file(&path) {
                    Ok(file) => *sink = Sink::File(file),
                    Err(e) => {
                        self.counters
                            .file_write_errors
                            .fetch_add(1, Ordering::Relaxed);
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
            self.pending.lock().unwrap().drain_entries()
        };
        for entry in pending {
            self.output(entry);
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
            ring: Mutex::new(LogQueue::ring()),
            host_sink: Mutex::new(None),
            observable: AtomicBool::new(true),
            base: Instant::now(),
            started: Mutex::new(true),
            pending: Mutex::new(LogQueue::pending()),
            subscribers: tokio::sync::broadcast::channel(LOG_BROADCAST_CAPACITY).0,
            warn_limiter: Mutex::new(WarnLimiter::default()),
            counters: LogCounters::default(),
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

    fn log_entry(&self, level: Level, tag: &str, id: Option<(u32, Instant)>, message: String) {
        // observableLogger.Log: entries above the configured level
        // still reach platform writers and observable subscribers;
        // only the console/file writer is level-filtered (output).
        if !self.would_log(level) {
            return;
        }
        // Batch 4: cap the entry at the entrance, before
        // the warn limiter keys on it, so huge messages
        // cannot grow the limiter map or any queue/file/
        // host payload. Panic/fatal take the same path.
        let (mut tag, mut message, mut truncated) = truncate_entry(tag, message);
        if level == Level::Warn {
            match self
                .warn_limiter
                .lock()
                .unwrap()
                .admit(&tag, &message, Instant::now())
            {
                Some(suffix) => {
                    if append_warn_suffix(&mut tag, &mut message, &suffix) {
                        truncated = true;
                    }
                }
                None => {
                    self.counters
                        .warn_suppressed_total
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
        if truncated {
            self.counters.truncated.fetch_add(1, Ordering::Relaxed);
        }
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = LogEntry {
            level,
            message,
            at,
            tag,
            id,
        };
        if level != Level::Fatal && level != Level::Panic && !*self.started.lock().unwrap() {
            let lost = self.pending.lock().unwrap().push(entry);
            if lost > 0 {
                self.counters
                    .pending_evicted
                    .fetch_add(lost, Ordering::Relaxed);
            }
            return;
        }
        self.output(entry);
    }

    /// Append one line to the file sink, rotating first
    /// when the line would cross the 4MiB cap (batch 4).
    /// Rotation/open/write failures are counted and the
    /// sink degrades to Discard on rotation failure, so a
    /// broken path can never grow the file without bound;
    /// plain write failures keep the sink for the next
    /// line. Never logs the failure (recursion).
    fn write_file_line(&self, sink: Sink, line: &str) -> Sink {
        let Sink::File(mut file_sink) = sink else {
            return sink;
        };
        let line_len = line.len() as u64 + 1;
        if file_sink.size > 0 && file_sink.size + line_len > LOG_FILE_MAX_BYTES {
            let path = file_sink.path.clone();
            drop(file_sink);
            match rotate_log_files(&path).and_then(|()| open_log_file(&path)) {
                Ok(new_sink) => file_sink = new_sink,
                Err(_) => {
                    self.counters
                        .file_write_errors
                        .fetch_add(1, Ordering::Relaxed);
                    return Sink::Discard;
                }
            }
        }
        match writeln!(file_sink.file, "{line}").and_then(|()| file_sink.file.flush()) {
            Ok(()) => file_sink.size += line_len,
            Err(_) => {
                self.counters
                    .file_write_errors
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        Sink::File(file_sink)
    }

    /// observable.go output(): console/file first (panic panics,
    /// fatal exits 1, both only when level-filtered in), then
    /// observable ring, then platform (host) writer.
    fn output(&self, entry: LogEntry) {
        let level = entry.level;
        // Formatted at most once, shared by console/file and
        // the host sink below.
        let formatted = if level <= self.level {
            let line = self.format(&entry);
            let mut sink_guard = self.sink.lock().unwrap();
            let mut sink = std::mem::replace(&mut *sink_guard, Sink::Discard);
            match &mut sink {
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
                Sink::File(_) => {
                    sink = self.write_file_line(sink, &line);
                }
                Sink::FilePath(_) | Sink::Discard | Sink::Capture => {}
            }
            *sink_guard = sink;
            drop(sink_guard);
            if level == Level::Panic {
                panic!("{line}");
            }
            if level == Level::Fatal {
                std::process::exit(1);
            }
            Some(line)
        } else {
            None
        };
        let observable = self.observable.load(Ordering::SeqCst);
        if observable {
            let lost = self.ring.lock().unwrap().push(entry.clone());
            if lost > 0 {
                self.counters
                    .ring_evicted
                    .fetch_add(lost, Ordering::Relaxed);
            }
            // No receivers is not lag; lagging receivers
            // report `Lagged(n)` via
            // `record_broadcast_lagged`.
        }
        // Host receives formatted line after broadcast; only a
        // filtered entry may still be needed for lazy formatting.
        if let Some(line) = formatted {
            if observable {
                let _ = self.subscribers.send(entry);
            }
            if let Some(sink) = self.host_sink.lock().unwrap().clone() {
                sink(level, &line);
            }
        } else {
            if observable {
                let _ = self.subscribers.send(entry.clone());
            }
            if let Some(sink) = self.host_sink.lock().unwrap().clone() {
                sink(level, &self.format(&entry));
            }
        }
    }

    /// format.go writePrefix: uppercase label, aurora colors on
    /// console (disabled for file output), elapsed-seconds
    /// bracket by default, full local timestamp when configured,
    /// no prefix timestamp for file output without `timestamp`.
    fn format(&self, entry: &LogEntry) -> String {
        use std::fmt::Write as _;

        // Like log/format.go, reserve space for the prefix once and append
        // directly to the line. The hint is not a limit on message length.
        let (label, color) = match entry.level {
            Level::Panic => ("PANIC", "\x1b[31m"),
            Level::Fatal => ("FATAL", "\x1b[31m"),
            Level::Error => ("ERROR", "\x1b[31m"),
            Level::Warn => ("WARN", "\x1b[33m"),
            Level::Info => ("INFO", "\x1b[36m"),
            Level::Debug => ("DEBUG", "\x1b[37m"),
            Level::Trace => ("TRACE", "\x1b[37m"),
        };
        let mut out = String::with_capacity(entry.tag.len() + entry.message.len() + 64);
        if self.timestamp {
            out.push_str(&format_timestamp(entry.at));
            out.push(' ');
        }
        if self.to_file {
            out.push_str(label);
        } else {
            out.push_str(color);
            out.push_str(label);
            out.push_str("\x1b[0m");
            if !self.timestamp {
                write!(out, "[{:04}]", self.base.elapsed().as_secs()).unwrap();
            }
        }
        out.push(' ');
        if let Some((id, created)) = entry.id {
            if self.to_file {
                write!(out, "[{id} ").unwrap();
            } else {
                write!(out, "[\x1b[38;5;{}m{id}\x1b[0m ", color_for_id(id)).unwrap();
            }
            out.push_str(&format_duration(created.elapsed()));
            out.push_str("] ");
        }
        if !entry.tag.is_empty() {
            out.push_str(&entry.tag);
            out.push_str(": ");
        }
        out.push_str(&entry.message);
        out
    }

    /// Entries at or below `max_level` emitted at/after `since`
    /// (unix seconds), oldest first. Backs clash_api `/logs`.
    pub fn entries_since(&self, max_level: Level, since: u64) -> Vec<LogEntry> {
        self.ring
            .lock()
            .unwrap()
            .entries()
            .into_iter()
            .filter(|e| e.level <= max_level && e.at >= since)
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
        // Queues and warn windows only: boundedness
        // counters are monotonic and survive clear
        // (batch 4), so hosts can diff snapshots.
        self.ring.lock().unwrap().clear();
        self.pending.lock().unwrap().clear();
        self.warn_limiter.lock().unwrap().windows.clear();
    }

    pub fn entries(&self) -> Vec<LogEntry> {
        self.ring.lock().unwrap().entries()
    }

    /// Boundedness counters + live queue depths (batch 4).
    pub fn stats(&self) -> LogStats {
        let ring = self.ring.lock().unwrap();
        let pending = self.pending.lock().unwrap();
        LogStats {
            truncated: self.counters.truncated.load(Ordering::Relaxed),
            ring_evicted: self.counters.ring_evicted.load(Ordering::Relaxed),
            pending_evicted: self.counters.pending_evicted.load(Ordering::Relaxed),
            warn_suppressed_total: self.counters.warn_suppressed_total.load(Ordering::Relaxed),
            file_write_errors: self.counters.file_write_errors.load(Ordering::Relaxed),
            broadcast_lagged: self.counters.broadcast_lagged.load(Ordering::Relaxed),
            ring_entries: ring.len(),
            ring_bytes: ring.bytes(),
            pending_entries: pending.len(),
            pending_bytes: pending.bytes(),
        }
    }

    /// Accumulate broadcast entries a subscriber skipped
    /// (`RecvError::Lagged(n)`); the sender cannot observe
    /// lag, so subscribers report it here (batch 4).
    pub fn record_broadcast_lagged(&self, skipped: u64) {
        self.counters
            .broadcast_lagged
            .fetch_add(skipped, Ordering::Relaxed);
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
        for i in 0..(LOG_PENDING_MAX_ENTRIES + 76) {
            logger.log(Level::Info, format!("msg-{i}"));
        }
        let stats = logger.stats();
        assert_eq!(stats.pending_entries, LOG_PENDING_MAX_ENTRIES);
        assert!(stats.pending_bytes <= LOG_PENDING_MAX_BYTES);
        assert_eq!(stats.pending_evicted, 76);
        logger.start().unwrap();
        let entries = logger.entries();
        assert_eq!(entries.len(), LOG_PENDING_MAX_ENTRIES);
        assert_eq!(entries[0].message, "msg-76", "oldest pending drops first");

        let logger = Logger::new(false, None, Some(path.to_str().unwrap()), false, true).unwrap();
        logger.log(Level::Info, "cleared before start");
        logger.clear();
        logger.start().unwrap();
        assert!(logger.entries().is_empty(), "clear must drop pending too");
        // Counters survive clear (batch 4).
        let logger = Logger::capture(Level::Trace);
        logger.log(Level::Info, "x".repeat(LOG_ENTRY_MAX_BYTES * 2));
        for _ in 0..(WARN_BURST + 3) {
            logger.log(Level::Warn, "same warning");
        }
        let before = logger.stats();
        assert_eq!(before.truncated, 1);
        assert_eq!(before.warn_suppressed_total, 3);
        logger.clear();
        assert!(logger.entries().is_empty());
        let after = logger.stats();
        assert_eq!(after.truncated, before.truncated);
        assert_eq!(after.warn_suppressed_total, before.warn_suppressed_total);
        assert_eq!(after.ring_entries, 0);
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
    #[test]
    fn entry_truncation_caps_tag_plus_message_with_marker() {
        let logger = Logger::capture(Level::Trace);
        // ASCII flood: tag counts against the 16KiB budget.
        logger.log_tagged(Level::Info, "dns", "x".repeat(100_000));
        // Multi-byte flood: truncation lands on a char
        // boundary (a valid String by construction) and
        // the marker is inside the budget.
        logger.log_tagged(Level::Info, "dns", "界".repeat(10_000));
        // A tag that alone fills the budget is truncated
        // itself; the message becomes just the marker.
        logger.log_tagged(Level::Info, &"t".repeat(20_000), "hello");
        // Exactly at the cap: untouched, no marker.
        logger.log_tagged(Level::Info, "dns", "y".repeat(LOG_ENTRY_MAX_BYTES - 3));
        let entries = logger.entries();
        assert_eq!(entries.len(), 4);
        for entry in &entries[..3] {
            assert!(
                entry.tag.len() + entry.message.len() <= LOG_ENTRY_MAX_BYTES,
                "tag {} + message {} over cap",
                entry.tag.len(),
                entry.message.len()
            );
            assert!(
                entry.message.ends_with(TRUNCATED_MARKER),
                "{}",
                entry.message
            );
        }
        assert!(entries[1].message.starts_with('界'));
        assert_eq!(entries[2].message, TRUNCATED_MARKER);
        assert!(!entries[3].message.contains(TRUNCATED_MARKER));
        assert_eq!(logger.stats().truncated, 3);
    }

    #[test]
    fn truncation_runs_before_warn_limiter() {
        // Warnings differing only past the truncation
        // point are identical after truncation, so the
        // limiter suppresses the flood instead of keying
        // on unbounded distinct messages.
        let logger = Logger::capture(Level::Trace);
        for i in 0..10 {
            logger.log(Level::Warn, format!("{}{i}", "x".repeat(20_000)));
        }
        let entries = logger.entries();
        assert_eq!(entries.len(), WARN_BURST as usize);
        assert!(entries.iter().all(
            |e| e.message.len() <= LOG_ENTRY_MAX_BYTES && e.message.ends_with(TRUNCATED_MARKER)
        ));
        let stats = logger.stats();
        assert_eq!(stats.truncated, WARN_BURST as u64);
        assert_eq!(stats.warn_suppressed_total, 10 - WARN_BURST as u64);
        // The suppressed-count suffix is preserved inside
        // the cap when it is appended to a truncated entry.
        let (mut tag, mut message, truncated) = truncate_entry("dns", "x".repeat(50_000));
        assert!(truncated);
        let suffix = " (suppressed 42 identical warnings in the last 60s)";
        assert!(append_warn_suffix(&mut tag, &mut message, suffix));
        assert!(tag.len() + message.len() <= LOG_ENTRY_MAX_BYTES);
        assert!(message.ends_with(suffix), "{message}");
        assert_eq!(message.matches(TRUNCATED_MARKER).count(), 1);
        // Huge tag + suffix still fits the cap.
        let (mut tag, mut message, _) = truncate_entry(&"t".repeat(20_000), "hello".into());
        assert!(append_warn_suffix(&mut tag, &mut message, suffix));
        assert!(tag.len() + message.len() <= LOG_ENTRY_MAX_BYTES);
        assert!(message.ends_with(suffix), "{message}");
    }

    #[test]
    fn panic_entry_is_truncated_before_panicking() {
        // Fatal takes the same log_entry path (process
        // exit cannot be exercised in-process).
        let logger = Logger::capture(Level::Trace);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            logger.log_tagged(Level::Panic, "dns", "x".repeat(100_000));
        }));
        let payload = result.expect_err("panic level must panic");
        let text = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(text.contains(TRUNCATED_MARKER), "panic payload truncated");
        assert!(text.len() < LOG_ENTRY_MAX_BYTES + 128, "{}", text.len());
        assert_eq!(logger.stats().truncated, 1);
    }

    fn sized(label: &str) -> String {
        format!("{label:<36}")
    }

    fn queued(level: Level, message: &str) -> LogEntry {
        LogEntry {
            level,
            message: message.to_string(),
            at: 0,
            tag: String::new(),
            id: None,
        }
    }

    #[test]
    fn queue_dual_ledger_and_reserved_partition() {
        // 10 entries / 1000 bytes, 3 / 300 reserved for
        // high: low is confined to 7 / 700. Each entry
        // accounts 64 overhead + 36 message = 100 bytes.
        let mut queue = LogQueue::new(10, 1000, 3, 300);
        for i in 0..7 {
            assert_eq!(
                queue.push(queued(Level::Info, &sized(&format!("low-{i:02}")))),
                0
            );
        }
        assert_eq!(queue.len(), 7);
        assert_eq!(queue.bytes(), 700);
        // Low byte/count partition full: oldest low goes,
        // reserve untouched.
        assert_eq!(queue.push(queued(Level::Debug, &sized("low-07"))), 1);
        assert_eq!(queue.len(), 7);
        assert!(!queue
            .entries()
            .iter()
            .any(|e| e.message.starts_with("low-00")));
        // High entries use the reserve up to the full caps.
        for i in 0..3 {
            assert_eq!(
                queue.push(queued(Level::Warn, &sized(&format!("hi-{i:02}")))),
                0
            );
        }
        assert_eq!(queue.len(), 10);
        assert_eq!(queue.bytes(), 1000);
        // Low flood still only evicts low.
        assert_eq!(queue.push(queued(Level::Info, &sized("low-08"))), 1);
        assert_eq!(
            queue
                .entries()
                .iter()
                .filter(|e| is_high_level(e.level))
                .count(),
            3
        );
        // High overflow evicts oldest low first, then high.
        assert_eq!(queue.push(queued(Level::Error, &sized("hi-03"))), 1);
        assert_eq!(
            queue
                .entries()
                .iter()
                .filter(|e| is_high_level(e.level))
                .count(),
            4
        );
        assert_eq!(queue.len(), 10);
        assert!(queue.bytes() <= 1000);
        // Insertion order is preserved across partitions.
        let messages: Vec<String> = queue.entries().into_iter().map(|e| e.message).collect();
        assert!(messages[0].starts_with("low-03"), "{messages:?}");
        assert!(
            messages.last().unwrap().starts_with("hi-03"),
            "{messages:?}"
        );

        // All-high queue: an incoming low entry is dropped
        // rather than displacing protected entries.
        let mut queue = LogQueue::new(3, 300, 1, 100);
        for i in 0..3 {
            queue.push(queued(Level::Error, &sized(&format!("hi-{i:02}"))));
        }
        assert_eq!(queue.push(queued(Level::Info, &sized("low-00"))), 1);
        assert_eq!(queue.len(), 3);
        assert!(queue.entries().iter().all(|e| is_high_level(e.level)));
        // Byte ledger alone binds even under the count cap.
        let mut queue = LogQueue::new(100, 1000, 0, 0);
        for _ in 0..20 {
            queue.push(queued(Level::Info, &"x".repeat(136)));
        }
        assert_eq!(queue.len(), 5);
        assert_eq!(queue.bytes(), 1000);
    }

    #[test]
    fn ring_count_and_byte_caps_with_level_protection() {
        let logger = Logger::capture(Level::Trace);
        let low_cap = LOG_RING_MAX_ENTRIES - LOG_RING_RESERVED_ENTRIES;
        for i in 0..(low_cap + 500) {
            logger.log(Level::Info, format!("info-{i}"));
        }
        let stats = logger.stats();
        assert_eq!(
            stats.ring_entries, low_cap,
            "low confined to unreserved partition"
        );
        assert_eq!(stats.ring_evicted, 500);
        // Warn entries fill the reserve without evicting low.
        for i in 0..LOG_RING_RESERVED_ENTRIES {
            logger.log(Level::Warn, format!("warn-{i}"));
        }
        let stats = logger.stats();
        assert_eq!(stats.ring_entries, LOG_RING_MAX_ENTRIES);
        assert_eq!(stats.ring_evicted, 500);
        // Debug flood evicts only low; every warn survives.
        for i in 0..1000 {
            logger.log(Level::Debug, format!("debug-{i}"));
        }
        let entries = logger.entries();
        assert_eq!(entries.len(), LOG_RING_MAX_ENTRIES);
        assert_eq!(
            entries.iter().filter(|e| e.level == Level::Warn).count(),
            LOG_RING_RESERVED_ENTRIES
        );
        // Byte ledger: 16KiB-class low entries bind on
        // bytes long before the count cap.
        let logger = Logger::capture(Level::Trace);
        for _ in 0..300 {
            logger.log(Level::Info, "x".repeat(16_000));
        }
        let stats = logger.stats();
        assert!(stats.ring_bytes <= LOG_RING_MAX_BYTES - LOG_RING_RESERVED_BYTES);
        assert!(stats.ring_entries < 300);
        assert!(stats.ring_evicted > 0);
        // High entries may spend the reserved bytes too.
        for i in 0..100 {
            logger.log(Level::Error, format!("{}{i}", "e".repeat(16_000)));
        }
        let stats = logger.stats();
        assert!(stats.ring_bytes <= LOG_RING_MAX_BYTES);
        assert!(stats.ring_bytes > LOG_RING_MAX_BYTES - LOG_RING_RESERVED_BYTES);
    }

    #[test]
    fn pending_byte_cap_binds_before_start() {
        let path = std::env::temp_dir().join(format!(
            "sing-box-log-pending-bytes-test-{}.log",
            std::process::id()
        ));
        let logger = Logger::new(false, None, Some(path.to_str().unwrap()), false, true).unwrap();
        for _ in 0..100 {
            logger.log(Level::Info, "x".repeat(16_000));
        }
        let stats = logger.stats();
        assert!(stats.pending_bytes <= LOG_PENDING_MAX_BYTES, "{stats:?}");
        assert!(stats.pending_entries < 100);
        assert!(stats.pending_evicted > 0);
        logger.start().unwrap();
        assert_eq!(logger.entries().len(), stats.pending_entries);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn broadcast_lagged_accumulates_from_subscriber_reports() {
        assert_eq!(LOG_BROADCAST_CAPACITY, 128);
        let logger = Logger::capture(Level::Trace);
        let mut subscription = logger.subscribe();
        for i in 0..200 {
            logger.log(Level::Info, format!("msg-{i}"));
        }
        let lagged = match subscription.try_recv() {
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(n)) => n,
            other => panic!("expected Lagged, got {other:?}"),
        };
        assert_eq!(lagged, 200 - LOG_BROADCAST_CAPACITY as u64);
        logger.record_broadcast_lagged(lagged);
        logger.record_broadcast_lagged(3);
        assert_eq!(logger.stats().broadcast_lagged, lagged + 3);
        logger.clear();
        assert_eq!(logger.stats().broadcast_lagged, lagged + 3);
    }

    fn log_test_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sing-box-log-{name}-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn file_rotation_keeps_three_files_within_total_cap() {
        let dir = log_test_dir("rotate");
        let path = dir.join("app.log");
        std::fs::write(&path, vec![b'a'; (LOG_FILE_MAX_BYTES - 10) as usize]).unwrap();
        std::fs::write(rotated_path(path.to_str().unwrap(), 1), "old-one").unwrap();
        std::fs::write(rotated_path(path.to_str().unwrap(), 2), "old-two").unwrap();
        let logger = Logger::new(false, None, Some(path.to_str().unwrap()), false, true).unwrap();
        logger.start().unwrap();
        // This line crosses the cap: rotate, then write.
        logger.log(Level::Info, "rotate-me-please");
        let main = std::fs::read_to_string(&path).unwrap();
        assert!(main.contains("rotate-me-please"), "{main}");
        assert_eq!(
            std::fs::metadata(rotated_path(path.to_str().unwrap(), 1))
                .unwrap()
                .len(),
            LOG_FILE_MAX_BYTES - 10
        );
        assert_eq!(
            std::fs::read_to_string(rotated_path(path.to_str().unwrap(), 2)).unwrap(),
            "old-one",
            "oldest backup dropped, .1 shifted to .2"
        );
        assert!(!std::path::Path::new(&rotated_path(path.to_str().unwrap(), 3)).exists());
        let total: u64 = [0, 1, 2]
            .iter()
            .map(|i| {
                let p = if *i == 0 {
                    path.clone()
                } else {
                    std::path::PathBuf::from(rotated_path(path.to_str().unwrap(), *i))
                };
                std::fs::metadata(p).unwrap().len()
            })
            .sum();
        assert!(total <= 3 * LOG_FILE_MAX_BYTES, "{total}");
        assert_eq!(logger.stats().file_write_errors, 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn oversize_preexisting_file_rotates_at_start() {
        let dir = log_test_dir("oversize");
        let path = dir.join("app.log");
        std::fs::write(&path, vec![b'b'; (LOG_FILE_MAX_BYTES + 100) as usize]).unwrap();
        // Oversize backup is dropped, not shifted, so the
        // total bound holds from startup.
        std::fs::write(
            rotated_path(path.to_str().unwrap(), 1),
            vec![b'c'; (LOG_FILE_MAX_BYTES + 100) as usize],
        )
        .unwrap();
        std::fs::write(rotated_path(path.to_str().unwrap(), 2), "old-two").unwrap();
        let logger = Logger::new(false, None, Some(path.to_str().unwrap()), false, true).unwrap();
        logger.start().unwrap();
        logger.log(Level::Info, "after-rotate");
        let main = std::fs::read_to_string(&path).unwrap();
        assert!(main.contains("after-rotate"), "{main}");
        assert!(
            !std::path::Path::new(&rotated_path(path.to_str().unwrap(), 1)).exists(),
            "oversize pre-existing main dropped, not rotated, so the 12MiB total holds"
        );
        assert!(
            !std::path::Path::new(&rotated_path(path.to_str().unwrap(), 2)).exists(),
            "oversize backup dropped instead of shifted"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_write_and_open_failures_are_counted() {
        // Open failure: counted, Discard sink, error
        // returned (upstream shape), no log recursion.
        let dir = log_test_dir("io-errors");
        let missing = dir.join("missing/app.log");
        let logger =
            Logger::new(false, None, Some(missing.to_str().unwrap()), false, true).unwrap();
        assert!(logger.start().is_err());
        assert_eq!(logger.stats().file_write_errors, 1);
        logger.log(Level::Error, "still observable");
        assert_eq!(logger.entries().len(), 1);
        // A read-only handle exercises the actual failing write path even
        // on Unix targets without a full device. No host paths are required.
        #[cfg(unix)]
        {
            let path = dir.join("write.log");
            let logger =
                Logger::new(false, None, Some(path.to_str().unwrap()), false, true).unwrap();
            logger.start().unwrap();
            {
                let mut sink = logger.sink.lock().unwrap();
                let Sink::File(file) = &mut *sink else {
                    panic!("file sink was not opened")
                };
                file.file = std::fs::File::open(&path).unwrap();
            }
            assert_eq!(logger.stats().file_write_errors, 0);
            logger.log(Level::Info, "boom");
            assert!(
                logger.stats().file_write_errors >= 1,
                "{:?}",
                logger.stats()
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
