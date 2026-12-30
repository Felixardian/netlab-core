// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- oom-killer (`service/oomkiller`) ----

/// Pressure state (oomkiller policy.go): 0 normal, 1 armed,
/// 2 triggered.
pub struct OomState {
    /// Shared with TUN stacks as their memory-pressure
    /// source (sing-tun StackOptions.MemoryPressure;
    /// armed=1 Warning, triggered=2 Critical).
    pub pressure: Arc<AtomicU8>,
    pub last_usage: AtomicU64,
    pub triggers: AtomicU64,
    pub recorder: Mutex<Option<Arc<OomRecorder>>>,
    /// Host flag: running under an Apple network extension
    /// (policy.go policyModeNetworkExtension, iOS only).
    pub under_network_extension: AtomicBool,
    /// Host critical-trim signal: arm the growth-rate
    /// baseline at the next poll (timer_darwin.go
    /// pendingPressureBaseline analogue).
    pub arm_baseline: AtomicBool,
}

impl Default for OomState {
    fn default() -> Self {
        Self {
            pressure: Arc::new(AtomicU8::new(0)),
            last_usage: AtomicU64::new(0),
            triggers: AtomicU64::new(0),
            recorder: Mutex::new(None),
            under_network_extension: AtomicBool::new(false),
            arm_baseline: AtomicBool::new(false),
        }
    }
}

/// Process RSS from /proc/self/status (Linux/Android).
pub(crate) fn process_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// MemAvailable from /proc/meminfo (Linux/Android).
pub(crate) fn available_memory_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// `service/oomkiller/timer.go` adaptive timer state machine.
/// Pure (sample + clock in, decision out) so the thresholds,
/// growth-rate trigger, reset suppression and interval
/// adaptation are unit-testable without /proc.
pub struct OomTimer {
    pub(crate) memory_limit: u64,
    pub(crate) safety_margin: u64,
    pub(crate) has_safety_margin: bool,
    pub(crate) min_interval: Duration,
    pub(crate) max_interval: Duration,
    pub(crate) state: u8,
    pub(crate) current_interval: Duration,
    pub(crate) baseline: Option<(u64, Instant)>,
    pub(crate) pending_baseline: bool,
    pub(crate) has_reset: bool,
    pub(crate) best_usage_since_reset: u64,
    pub(crate) best_available_since_reset: u64,
}

pub struct OomDecision {
    pub state: u8,
    pub triggered: bool,
    pub rate_triggered: bool,
    pub interval: Duration,
}

impl OomTimer {
    pub fn new(
        memory_limit: u64,
        safety_margin: Option<u64>,
        min_interval: Duration,
        max_interval: Duration,
    ) -> Self {
        let (safety_margin, has_safety_margin) = match safety_margin {
            Some(margin) if margin > 0 => (margin, true),
            _ if memory_limit > 0 => (5 * 1024 * 1024, true),
            _ => (0, false),
        };
        Self {
            memory_limit,
            safety_margin,
            has_safety_margin,
            min_interval,
            max_interval,
            state: 0,
            current_interval: Duration::ZERO,
            baseline: None,
            pending_baseline: false,
            has_reset: false,
            best_usage_since_reset: 0,
            best_available_since_reset: 0,
        }
    }

    /// computeLimitThresholds: (trigger, armed, resume).
    pub fn limit_thresholds(&self) -> (u64, u64, u64) {
        let trigger_margin = self.safety_margin.min(self.memory_limit);
        let armed_margin = (trigger_margin * 2).min(self.memory_limit);
        let resume_margin = (trigger_margin * 4).min(self.memory_limit);
        (
            self.memory_limit - trigger_margin,
            self.memory_limit - armed_margin,
            self.memory_limit - resume_margin,
        )
    }

    /// availableThresholds: trigger margin is the configured
    /// safety margin, else clamp(usage/4, 32MiB, 128MiB);
    /// armed 2x, resume 4x (compared against available).
    pub fn available_thresholds(&self, usage: u64) -> (u64, u64, u64) {
        let trigger = if self.has_safety_margin {
            self.safety_margin
        } else if usage == 0 {
            32 * 1024 * 1024
        } else {
            (usage / 4).clamp(32 * 1024 * 1024, 128 * 1024 * 1024)
        };
        (trigger, trigger * 2, trigger * 4)
    }

    pub(crate) fn next_state(&self, usage: u64, available: Option<u64>) -> u8 {
        if self.memory_limit > 0 {
            let (trigger, armed, _) = self.limit_thresholds();
            if usage >= trigger {
                2
            } else if usage >= armed {
                1
            } else {
                0
            }
        } else {
            let Some(available) = available else {
                return 0;
            };
            let (trigger, armed, _) = self.available_thresholds(usage);
            if available <= trigger {
                2
            } else if available <= armed {
                1
            } else {
                0
            }
        }
    }

    pub(crate) fn reset_due(&self, usage: u64, available: Option<u64>) -> bool {
        if !self.has_reset {
            return true;
        }
        if self.memory_limit > 0 {
            let (trigger, armed, _) = self.limit_thresholds();
            usage.saturating_sub(self.best_usage_since_reset) >= trigger - armed
        } else {
            let Some(available) = available else {
                return false;
            };
            let (trigger, armed, _) = self.available_thresholds(usage);
            self.best_available_since_reset.saturating_sub(available) >= armed - trigger
        }
    }

    /// Arm the growth-rate baseline at the next poll
    /// (official timer_darwin.go pressure callback sets
    /// forceMinInterval + pendingPressureBaseline; the
    /// baseline then forces min-interval polling until it
    /// ages past max_interval). Without an armed baseline
    /// the timer backs off to max_interval (10s default)
    /// exactly like official intervalForState — before
    /// detail batch 6 this timer re-baselined itself on
    /// every expiry and therefore polled at min_interval
    /// (100ms) forever, 100x the official steady wakeup
    /// rate.
    pub fn arm_pressure_baseline(&mut self) {
        self.pending_baseline = true;
    }

    pub fn poll(&mut self, usage: u64, available: Option<u64>, now: Instant) -> OomDecision {
        if self.pending_baseline {
            self.baseline = Some((usage, now));
            self.pending_baseline = false;
        }
        self.state = self.next_state(usage, available);
        if self.has_reset {
            self.best_usage_since_reset = self.best_usage_since_reset.min(usage);
            if let Some(available) = available {
                self.best_available_since_reset = self.best_available_since_reset.max(available);
            }
        }
        if self.state == 0 {
            if let Some((_, baseline_time)) = self.baseline {
                if now.duration_since(baseline_time) > self.max_interval {
                    self.baseline = None;
                }
            }
        }
        let interval = if self.state != 0 || self.baseline.is_some() {
            self.current_interval = self.min_interval;
            self.min_interval
        } else if self.current_interval.is_zero() {
            self.current_interval = self.max_interval;
            self.max_interval
        } else {
            self.current_interval = (self.current_interval * 2).min(self.max_interval);
            self.current_interval
        };
        let mut triggered = self.state == 2 && self.reset_due(usage, available);
        let mut rate_triggered = false;
        if !triggered && self.memory_limit > 0 && usage < self.memory_limit {
            if let Some((baseline_usage, baseline_time)) = self.baseline {
                if usage > baseline_usage {
                    let elapsed = now.duration_since(baseline_time);
                    if elapsed >= self.min_interval / 2 && !elapsed.is_zero() {
                        let growth = usage - baseline_usage;
                        let rate = growth as f64 / elapsed.as_secs_f64();
                        let headroom = self.memory_limit - usage;
                        let seconds_until_limit = headroom as f64 / rate;
                        let lookahead = (interval * 2).min(Duration::from_secs(1));
                        if seconds_until_limit < lookahead.as_secs_f64() {
                            triggered = true;
                            rate_triggered = true;
                            self.state = 2;
                        }
                    }
                }
            }
        }
        if triggered {
            self.has_reset = true;
            self.best_usage_since_reset = usage;
            self.best_available_since_reset = available.unwrap_or(0);
            // Official releaseMemory does not re-arm the
            // baseline; only the OS pressure callback does
            // (timer_darwin.go). The triggered state itself
            // forces min-interval polling meanwhile.
        }
        OomDecision {
            state: self.state,
            triggered,
            rate_triggered,
            interval,
        }
    }
}

/// Host-driven OOM recorder (`service/oomkiller/recorder.go`
/// subset): when the host sets a base path, samples/state
/// changes/resets append to `oom_draft/{timeline,events}.jsonl`
/// with `metadata.json`; a pre-existing draft is promoted to
/// `oom_reports/<unix>` on setup (PromoteDraft), and
/// write_oom_report copies the current draft there
/// (WriteReport). On a triggered reset the recorder also
/// writes a heap-dump approximation (legacy Go heap
/// profile text shape carrying process figures, mappings
/// and the thread list — no Go object graph exists here;
/// the file header states that) and the service returns
/// free allocator pages to the OS (releaseIdleMemory /
/// debug.FreeOSMemory analogue: malloc_trim).
pub struct OomRecorder {
    pub base_path: std::path::PathBuf,
    pub(crate) last_row: Mutex<Option<(Instant, u8)>>,
}

impl OomRecorder {
    pub(crate) fn draft_path(&self) -> std::path::PathBuf {
        self.base_path.join("oom_draft")
    }

    pub(crate) fn append_jsonl(&self, file: &str, value: &serde_json::Value) {
        use std::io::Write;
        let draft = self.draft_path();
        let _ = std::fs::create_dir_all(&draft);
        if let Ok(mut handle) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(draft.join(file))
        {
            let _ = writeln!(handle, "{value}");
        }
    }

    pub(crate) fn sample(&self, usage: u64, available: Option<u64>, state: u8, connections: usize) {
        let now = Instant::now();
        let mut last = self.last_row.lock().unwrap();
        let due = match *last {
            None => true,
            Some((at, last_state)) => {
                let interval = if state != 0 || last_state != 0 {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(60)
                };
                now.duration_since(at) >= interval
            }
        };
        if !due {
            return;
        }
        *last = Some((now, state));
        drop(last);
        let mut row = serde_json::json!({
            "at": unix_to_rfc3339(unix_now() as i64),
            "state": match state { 1 => "armed", 2 => "triggered", _ => "normal" },
            "memoryBytes": usage,
        });
        if let Some(available) = available {
            row["availableBytes"] = serde_json::json!(available);
        }
        if connections > 0 {
            row["connections"] = serde_json::json!(connections);
        }
        self.append_jsonl("timeline.jsonl", &row);
    }

    pub(crate) fn event(&self, value: serde_json::Value) {
        self.append_jsonl("events.jsonl", &value);
    }

    /// Heap-dump approximation (S6): `heap-<unix>.prof.txt`
    /// in the draft, legacy heap-profile shape. Real
    /// contents: RSS/anon figures, /proc/self/maps
    /// mappings, OS thread list. Not a Go heap dump (no
    /// object graph / allocation sites in this kernel).
    pub(crate) fn heap_dump(&self, usage: u64, reason: &str) -> Option<std::path::PathBuf> {
        let draft = self.draft_path();
        std::fs::create_dir_all(&draft).ok()?;
        let path = draft.join(format!("heap-{}.prof.txt", unix_now()));
        let anon = crate::services::clash_memory_inuse_bytes();
        let mut out = format!(
            "heap profile: 1: {anon} [1: {anon}] @ heap/1048576\n1: {anon} [1: {anon}] @ 0x0\n#\t0x0\trust-kernel process (no allocation-site tracking)\n\n# runtime.MemStats\n# Alloc = {anon}\n# Sys = {usage}\n# NumGC = 0\n# approximation: heap dump from process figures (reason: {reason}), not a Go heap dump; no object graph in this Rust kernel\n"
        );
        if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
            out.push_str("\n# mappings (/proc/self/maps)\n");
            out.push_str(&maps);
        }
        if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
            out.push_str("\n# threads\n");
            let mut tids: Vec<String> = entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            tids.sort();
            for tid in tids {
                let name = std::fs::read_to_string(format!("/proc/self/task/{tid}/comm"))
                    .map(|name| name.trim().to_string())
                    .unwrap_or_default();
                out.push_str(&format!("thread {tid} {name}\n"));
            }
        }
        std::fs::write(&path, out).ok()?;
        self.event(serde_json::json!({
            "t": "heap_dump",
            "at": unix_to_rfc3339(unix_now() as i64),
            "file": path.file_name().map(|name| name.to_string_lossy().into_owned()),
            "reason": reason,
            "memoryBytes": usage,
        }));
        Some(path)
    }

    pub(crate) fn write_report(&self) -> Result<std::path::PathBuf, CoreError> {
        let draft = self.draft_path();
        if !draft.exists() {
            return Err(msg("oom recorder: no draft to report"));
        }
        let reports = self.base_path.join("oom_reports");
        std::fs::create_dir_all(&reports).map_err(|e| msg(format!("oom recorder: {e}")))?;
        let target = reports.join(unix_now().to_string());
        std::fs::create_dir_all(&target).map_err(|e| msg(format!("oom recorder: {e}")))?;
        for entry in std::fs::read_dir(&draft)
            .map_err(|e| msg(format!("oom recorder: {e}")))?
            .flatten()
        {
            let _ = std::fs::copy(entry.path(), target.join(entry.file_name()));
        }
        self.event(serde_json::json!({
            "t": "report",
            "at": unix_to_rfc3339(unix_now() as i64),
        }));
        Ok(target)
    }
}

pub(crate) fn start_oom_killer(
    engine: &Arc<ServiceManager>,
    service: &common::Service,
) -> Result<(), CoreError> {
    // service/oomkiller/timer.go buildTimerConfig validation.
    let parse_interval =
        |value: &Option<String>, name: &str| -> Result<Option<Duration>, CoreError> {
            match value {
                None => Ok(None),
                Some(text) => {
                    let duration = common::parse_duration(text)
                        .ok_or_else(|| msg(format!("oom-killer: invalid {name}")))?;
                    if duration.is_zero() {
                        return Err(msg(format!("{name} must be greater than 0")));
                    }
                    Ok(Some(duration))
                }
            }
        };
    let min_interval = parse_interval(&service.min_interval, "min_interval")?
        .unwrap_or(Duration::from_millis(100));
    let max_interval =
        parse_interval(&service.max_interval, "max_interval")?.unwrap_or(Duration::from_secs(10));
    if max_interval < min_interval {
        return Err(msg(
            "max_interval must be greater than or equal to min_interval",
        ));
    }
    // policy.go resolvePolicyMode: iOS network extension
    // (50MiB) wins, then memory_limit, then available mode.
    let network_extension = cfg!(target_os = "ios")
        && engine
            .oom_state
            .under_network_extension
            .load(Ordering::Relaxed);
    let memory_limit = if network_extension {
        50 * 1024 * 1024
    } else {
        service.memory_limit.unwrap_or(0)
    };
    if memory_limit == 0 && available_memory_bytes().is_none() {
        return Err(msg(
            "memory pressure monitoring is not available on this platform without memory_limit",
        ));
    }
    let state = engine.oom_state.clone();
    let engine = engine.clone();
    let log_tag = common::instance_log_tag("service", "oom-killer", &service.tag);
    let mut timer = OomTimer::new(
        memory_limit,
        service.safety_margin,
        min_interval,
        max_interval,
    );
    runtime::spawn_scoped(async move {
        // Host keep-alive: former Arc<Engine> capture
        let _host_keepalive = engine.host();
        // First poll after min_interval (timer.go startLocked).
        let mut interval = min_interval;
        let mut previous_state = 0u8;
        let mut idle_release = IdleRelease::default();
        loop {
            tokio::time::sleep(interval).await;
            let usage = process_rss_bytes().unwrap_or(0);
            let available = if memory_limit == 0 || network_extension {
                available_memory_bytes()
            } else {
                None
            };
            if state.arm_baseline.swap(false, Ordering::Relaxed) {
                timer.arm_pressure_baseline();
            }
            state.last_usage.store(usage, Ordering::Relaxed);
            let decision = timer.poll(usage, available, Instant::now());
            interval = decision.interval;
            state.pressure.store(decision.state, Ordering::Relaxed);
            let connections = engine.host().connection_count();
            let above_resume = if memory_limit > 0 {
                usage >= timer.limit_thresholds().2
            } else {
                available.is_some_and(|v| v <= timer.available_thresholds(usage).2)
            };
            if idle_release.due(
                Instant::now(),
                connections,
                above_resume && !decision.triggered,
            ) {
                crate::services::spawn_free_os_memory();
            }
            let recorder = state.recorder.lock().unwrap().clone();
            if let Some(recorder) = &recorder {
                recorder.sample(usage, available, decision.state, connections);
                if decision.state != previous_state {
                    recorder.event(serde_json::json!({
                        "t": "state",
                        "at": unix_to_rfc3339(unix_now() as i64),
                        "state": match decision.state {
                            1 => "armed",
                            2 => "triggered",
                            _ => "normal",
                        },
                        "memoryBytes": usage,
                    }));
                }
            }
            previous_state = decision.state;
            if decision.triggered {
                state.triggers.fetch_add(1, Ordering::Relaxed);
                if decision.rate_triggered {
                    engine.log_tagged(
                        LogLevel::Error, &log_tag,
                        format!(
                            "memory growth rate critical, usage: {usage}, limit: {memory_limit}, resetting network"
                        ),
                    );
                } else if memory_limit > 0 {
                    engine.log_tagged(
                        LogLevel::Error, &log_tag,
                        format!(
                            "memory threshold reached, usage: {usage}, limit: {memory_limit}, headroom: {}, resetting network",
                            memory_limit.saturating_sub(usage)
                        ),
                    );
                } else {
                    engine.log_tagged(
                        LogLevel::Error, &log_tag,
                        format!(
                            "memory threshold reached, usage: {usage}, available: {}, resetting network",
                            available.unwrap_or(0)
                        ),
                    );
                }
                if let Some(recorder) = &recorder {
                    recorder.heap_dump(
                        usage,
                        if decision.rate_triggered {
                            "rate"
                        } else {
                            "threshold"
                        },
                    );
                }
                engine.host().close_all_connections();
                // releaseIdleMemory analogue: return free
                // allocator pages to the OS after the reset.
                crate::services::free_os_memory_forced();
                if let Some(recorder) = &recorder {
                    let after = process_rss_bytes().unwrap_or(0);
                    recorder.event(serde_json::json!({
                        "t": "reset",
                        "at": unix_to_rfc3339(unix_now() as i64),
                        "reason": if decision.rate_triggered { "rate" } else { "threshold" },
                        "memoryBytes": usage,
                        "memoryAfterBytes": after,
                        "memoryLimit": memory_limit,
                    }));
                }
            }
        }
    });
    Ok(())
}

// service/oomkiller/timer.go releaseIdleMemory: Rust has no GC cycle
// counter, so use the connection drop signal and the same one-second gate.
#[derive(Default)]
struct IdleRelease {
    previous: usize,
    last: Option<Instant>,
}
impl IdleRelease {
    fn due(&mut self, now: Instant, count: usize, eligible: bool) -> bool {
        let previous = std::mem::replace(&mut self.previous, count);
        if !eligible
            || previous.saturating_sub(count) < 16.max(previous / 10)
            || self
                .last
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(1))
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}
#[test]
fn batch114_idle_release_requires_drop_pressure_and_interval() {
    let t = Instant::now();
    let mut gate = IdleRelease::default();
    assert!(!gate.due(t, 1000, true));
    assert!(!gate.due(t, 901, true));
    assert!(gate.due(t, 810, true));
    assert!(!gate.due(t, 700, true));
    assert!(!gate.due(t + Duration::from_secs(1), 600, false));
    assert!(gate.due(t + Duration::from_secs(1), 540, true));
}
