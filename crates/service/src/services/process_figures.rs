// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- process figures (Go runtime equivalents) ----

/// Resident set size for observability status/metrics and
/// debug /debug/memory (VmRSS on Linux/Android, 0 elsewhere).
pub(crate) fn process_memory_bytes() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string("/proc/self/status")
            .map(|status| status_field_bytes(&status, "VmRSS:"))
            .unwrap_or(0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0
    }
}

/// One `Name:   1234 kB` field of /proc/self/status, in bytes
/// (0 when absent or unparsable).
fn status_field_bytes(status: &str, name: &str) -> u64 {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            if let Ok(kb) = rest.trim().trim_end_matches("kB").trim().parse::<u64>() {
                return kb * 1024;
            }
        }
    }
    0
}

/// clash_api in-use memory approximation of the official Go
/// formula (experimental/clashapi api_meta.go inuseMemory:
/// StackInuse + HeapInuse + HeapIdle - HeapReleased, i.e.
/// resident heap/stack the runtime retains, excluding code
/// and file mappings). The Linux analogue is RssAnon
/// (anonymous resident pages: allocator arenas + thread
/// stacks); kernels without RssAnon fall back to
/// VmRSS - RssFile - RssShmem, then to plain VmRSS. Still an
/// approximation (stated deviation): allocator-retained free
/// pages count as in use, matching HeapIdle-HeapReleased.
pub(crate) fn clash_memory_inuse_from_status(status: &str) -> u64 {
    let anon = status_field_bytes(status, "RssAnon:");
    if anon > 0 {
        return anon;
    }
    let rss = status_field_bytes(status, "VmRSS:");
    let file = status_field_bytes(status, "RssFile:");
    let shmem = status_field_bytes(status, "RssShmem:");
    if file > 0 || shmem > 0 {
        return rss.saturating_sub(file).saturating_sub(shmem);
    }
    rss
}

/// clash_api /memory `inuse` and /connections `memory`.
pub(crate) fn clash_memory_inuse_bytes() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string("/proc/self/status")
            .map(|status| clash_memory_inuse_from_status(&status))
            .unwrap_or(0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0
    }
}

/// Parse a cgroup memory limit file body: "max" (v2) and the
/// v1 near-2^63 sentinel mean unlimited (None).
fn parse_cgroup_memory_limit(body: &str) -> Option<u64> {
    let value: u64 = body.trim().parse().ok()?;
    if value >= (1u64 << 60) {
        None
    } else {
        Some(value)
    }
}

/// clash_api /memory `oslimit`: the tightest finite cgroup
/// memory limit on this process (v2 memory.max, else v1
/// memory.limit_in_bytes), walking from the process cgroup up
/// to the root; 0 when unlimited or unknown, matching the
/// official no-limit report.
pub(crate) fn clash_memory_oslimit_bytes() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut limits: Vec<u64> = Vec::new();
        // v2: "0::/path" in /proc/self/cgroup.
        if let Ok(cgroup) = std::fs::read_to_string("/proc/self/cgroup") {
            for line in cgroup.lines() {
                if let Some(path) = line.strip_prefix("0::") {
                    let mut dir = format!("/sys/fs/cgroup{}", path.trim());
                    loop {
                        if let Ok(body) = std::fs::read_to_string(format!("{dir}/memory.max")) {
                            if let Some(limit) = parse_cgroup_memory_limit(&body) {
                                limits.push(limit);
                            }
                        }
                        if dir == "/sys/fs/cgroup" {
                            break;
                        }
                        match dir.rfind('/') {
                            Some(idx) if idx >= "/sys/fs/cgroup".len() => dir.truncate(idx),
                            _ => break,
                        }
                    }
                }
            }
        }
        if limits.is_empty() {
            if let Ok(body) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
            {
                if let Some(limit) = parse_cgroup_memory_limit(&body) {
                    limits.push(limit);
                }
            }
        }
        limits.into_iter().min().unwrap_or(0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0
    }
}

/// clash_api /version string. The version is injected at
/// build time (crates/engine/build.rs: $SING_BOX_VERSION, falling
/// back to the crate version) instead of hard-coding the
/// official baseline release; a leading `v` on a release tag
/// is stripped to keep the official `sing-box X.Y.Z` shape.
pub(crate) fn clash_version() -> String {
    clash_version_string(env!("SING_BOX_BUILD_VERSION"))
}

/// Observability `singbox_build_info` go_version label
/// (experimental/observability metrics: official reports
/// runtime.Version(), e.g. "go1.24.0"). This kernel has no
/// Go runtime, so the label states that explicitly and
/// carries the rustc version that built the binary
/// (crates/engine/build.rs: $RUSTC --version) instead of a bare
/// "rust" placeholder or a fabricated Go version.
pub(crate) fn build_go_version_label() -> String {
    go_version_label(env!("SING_BOX_BUILD_RUSTC"))
}

pub(crate) fn go_version_label(rustc: &str) -> String {
    format!("none (Rust build, rustc {rustc})")
}

pub(crate) fn clash_version_string(injected: &str) -> String {
    let version = injected.trim();
    let version = match version.strip_prefix('v') {
        Some(rest) if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) => rest,
        _ => version,
    };
    format!("sing-box {version}")
}

/// Virtual memory size (v2ray GetSysStats Sys equivalent).
pub(crate) fn process_virtual_bytes() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmSize:") {
                    if let Ok(kb) = rest.trim().trim_end_matches("kB").trim().parse::<u64>() {
                        return kb * 1024;
                    }
                }
            }
        }
        0
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        process_memory_bytes()
    }
}

/// OS thread count (NumGoroutine equivalent).
pub(crate) fn process_thread_count() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Threads:") {
                    if let Ok(count) = rest.trim().parse::<u64>() {
                        return count;
                    }
                }
            }
        }
        0
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0
    }
}

/// debug.FreeOSMemory equivalent: return free heap pages to
/// the OS where the allocator supports it.
/// Fire-and-forget spawn_blocking(free_os_memory) with an
/// in-flight guard: the watchdog ticks every second and
/// /debug/gc is unauthenticated-rate, so without this a
/// slow trim stacks blocking tasks.
pub(crate) fn spawn_free_os_memory() {
    static IN_FLIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if IN_FLIGHT.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    tokio::task::spawn_blocking(|| {
        free_os_memory();
        IN_FLIGHT.store(false, std::sync::atomic::Ordering::SeqCst);
    });
}

pub(crate) fn free_os_memory() {
    // Detail batch 6: routed through
    // common::allocator_collect so Android/mimalloc
    // actually collects (mi_collect); before, this was
    // Linux/glibc malloc_trim only and a silent no-op on
    // the Android target where the memory page matters.
    common::allocator_collect(false);
}

/// Forced variant for the oom-killer reset path
/// (official releaseMemory -> debug.FreeOSMemory).
pub(crate) fn free_os_memory_forced() {
    common::allocator_collect(true);
}

/// Go time.Duration.String().
pub(crate) fn go_duration_string(duration: Duration) -> String {
    let nanos = duration.as_nanos();
    if nanos == 0 {
        return "0s".to_string();
    }
    if nanos < 1000 {
        return format!("{nanos}ns");
    }
    if nanos < 1_000_000 {
        return format!("{}µs", trim_fraction(nanos, 1000));
    }
    if nanos < 1_000_000_000 {
        return format!("{}ms", trim_fraction(nanos, 1_000_000));
    }
    let total_seconds = nanos / 1_000_000_000;
    let fraction = nanos % 1_000_000_000;
    let hours = total_seconds / 3600;
    let minutes = (total_seconds % 3600) / 60;
    let seconds = total_seconds % 60;
    let seconds_text = if fraction == 0 {
        format!("{seconds}s")
    } else {
        let mut frac = format!("{fraction:09}");
        while frac.ends_with('0') {
            frac.pop();
        }
        format!("{seconds}.{frac}s")
    };
    if hours > 0 {
        format!("{hours}h{minutes}m{seconds_text}")
    } else if minutes > 0 {
        format!("{minutes}m{seconds_text}")
    } else {
        seconds_text
    }
}

pub(crate) fn trim_fraction(nanos: u128, unit: u128) -> String {
    let whole = nanos / unit;
    let fraction = nanos % unit;
    if fraction == 0 {
        return whole.to_string();
    }
    let digits = unit.to_string().len() - 1;
    let mut frac = format!("{fraction:0digits$}");
    while frac.ends_with('0') {
        frac.pop();
    }
    format!("{whole}.{frac}")
}

/// Format unix milliseconds as RFC3339 (Go time.Time JSON).
pub(crate) fn rfc3339_ms(unix_ms: u64) -> String {
    jiff::Timestamp::from_millisecond(unix_ms as i64)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

pub(crate) fn base64_raw_url_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 63] as char);
        }
    }
    out
}

pub(crate) fn base64_raw_url_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            n |= value(*byte)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

// ---- periodic resource sample (C-level measurement) ----

/// USER_HZ: /proc/self/stat utime/stime are in clock ticks.
/// 100 on Linux/Android for every architecture we ship
/// (the kernel exports a fixed USER_HZ=100 to userspace
/// regardless of the internal HZ).
pub(crate) const USER_HZ: u64 = 100;

/// Parse utime+stime (fields 14+15) out of a /proc/self/stat
/// body. comm (field 2) is parenthesised and may itself
/// contain spaces/parens, so fields are counted from the
/// last ')': the token after it is field 3 (state), making
/// utime index 11 and stime index 12 of the remainder.
pub(crate) fn parse_stat_cpu_ticks(stat: &str) -> Option<u64> {
    let rest = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime + stime)
}

/// One plain-integer `Name:\t 1234` field of
/// /proc/self/status (0 when absent or unparsable).
fn status_field_u64(status: &str, name: &str) -> u64 {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            if let Ok(value) = rest.trim().parse::<u64>() {
                return value;
            }
        }
    }
    0
}

/// Cumulative process CPU ticks (utime+stime), 0 when
/// unavailable (non-Linux/Android or unreadable /proc).
pub(crate) fn process_cpu_ticks() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string("/proc/self/stat")
            .ok()
            .and_then(|stat| parse_stat_cpu_ticks(&stat))
            .unwrap_or(0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0
    }
}

/// Cumulative context switches (voluntary + nonvoluntary,
/// /proc/self/status). This is the wakeup/scheduling proxy
/// for the resource sample: a real kernel counter, but it
/// counts thread scheduling switches, not literal device
/// wakeups (see docs/perf-c-measurement.md for the stated
/// calibre). 0 when unavailable.
pub(crate) fn process_context_switches() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string("/proc/self/status")
            .map(|status| {
                status_field_u64(&status, "voluntary_ctxt_switches:")
                    + status_field_u64(&status, "nonvoluntary_ctxt_switches:")
            })
            .unwrap_or(0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0
    }
}

/// CPU percent over one sample interval: 100.0 = one core
/// fully busy for the whole interval (multi-core load can
/// exceed 100). 0 when the interval or counters are empty.
pub(crate) fn cpu_percent(prev_ticks: u64, ticks: u64, wall: Duration) -> f64 {
    let wall_secs = wall.as_secs_f64();
    if wall_secs <= 0.0 || ticks <= prev_ticks {
        return 0.0;
    }
    (ticks - prev_ticks) as f64 / USER_HZ as f64 / wall_secs * 100.0
}

/// One periodic resource sample. Cumulative counters
/// (cpu_s/up_mb/down_mb) are since process/engine start as
/// their sources define; cpu_pct/ctx_sw are per-interval.
/// No node/IP/token data by construction: process figures,
/// connection count and byte totals only.
pub(crate) struct ResourceSample {
    pub rss_bytes: u64,
    pub anon_bytes: u64,
    pub cpu_pct: f64,
    pub cpu_ticks: u64,
    pub threads: u64,
    pub conns: usize,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub ctx_sw_delta: u64,
    pub uptime: Duration,
}

/// Stable one-line format, greppable as `resource sample`:
/// `resource sample rss_mb=.. anon_mb=.. cpu_pct=.. cpu_s=..
/// threads=.. conns=.. up_mb=.. down_mb=.. ctx_sw=..
/// uptime_s=..` (MiB, one decimal; cpu_pct 100 = one core).
pub(crate) fn format_resource_sample(sample: &ResourceSample) -> String {
    let mib = |bytes: u64| bytes as f64 / 1_048_576.0;
    format!(
        "resource sample rss_mb={:.1} anon_mb={:.1} cpu_pct={:.1} cpu_s={:.1} threads={} conns={} up_mb={:.1} down_mb={:.1} ctx_sw={} uptime_s={}",
        mib(sample.rss_bytes),
        mib(sample.anon_bytes),
        sample.cpu_pct,
        sample.cpu_ticks as f64 / USER_HZ as f64,
        sample.threads,
        sample.conns,
        mib(sample.up_bytes),
        mib(sample.down_bytes),
        sample.ctx_sw_delta,
        sample.uptime.as_secs(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clash_memory_formula_prefers_anon_rss() {
        // Go inuseMemory analogue: anonymous resident pages
        // (heap + stacks retained), not file-backed mappings.
        let status = "VmRSS:\t  102400 kB\nRssAnon:\t   61440 kB\nRssFile:\t   40960 kB\nRssShmem:\t       0 kB\n";
        assert_eq!(clash_memory_inuse_from_status(status), 61440 * 1024);
        // No RssAnon (old kernel): VmRSS minus file/shmem.
        let status = "VmRSS:\t  102400 kB\nRssFile:\t   40960 kB\nRssShmem:\t    1024 kB\n";
        assert_eq!(
            clash_memory_inuse_from_status(status),
            (102400 - 40960 - 1024) * 1024
        );
        // Bare VmRSS only, and empty status.
        assert_eq!(
            clash_memory_inuse_from_status("VmRSS:\t  2048 kB\n"),
            2048 * 1024
        );
        assert_eq!(clash_memory_inuse_from_status(""), 0);
    }

    #[test]
    fn cgroup_memory_limit_parsing() {
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("536870912\n"), Some(536870912));
        // v1 unlimited sentinel.
        assert_eq!(parse_cgroup_memory_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_memory_limit(""), None);
    }

    #[test]
    fn stat_cpu_ticks_parse_past_comm() {
        // comm with spaces and parens; fields after the last
        // ')': state ppid pgrp session tty_nr tpgid flags
        // minflt cminflt majflt cmajflt utime stime ...
        let stat = "1234 (sing box (test)) S 1 2 3 4 5 6 7 8 9 10 150 50 0 0";
        assert_eq!(parse_stat_cpu_ticks(stat), Some(200));
        assert_eq!(parse_stat_cpu_ticks(""), None);
        assert_eq!(parse_stat_cpu_ticks("1 (x) S 1 2"), None);
    }

    #[test]
    fn cpu_percent_and_sample_format() {
        // 300 ticks = 3 CPU-seconds over 60 wall seconds
        // = 5% of one core.
        assert!((cpu_percent(100, 400, Duration::from_secs(60)) - 5.0).abs() < 1e-9);
        assert_eq!(cpu_percent(400, 400, Duration::from_secs(60)), 0.0);
        assert_eq!(cpu_percent(0, 100, Duration::ZERO), 0.0);
        let line = format_resource_sample(&ResourceSample {
            rss_bytes: 128 * 1_048_576,
            anon_bytes: 64 * 1_048_576,
            cpu_pct: 5.0,
            cpu_ticks: 12_340,
            threads: 42,
            conns: 7,
            up_bytes: 10 * 1_048_576,
            down_bytes: 20 * 1_048_576,
            ctx_sw_delta: 999,
            uptime: Duration::from_secs(3600),
        });
        assert_eq!(
            line,
            "resource sample rss_mb=128.0 anon_mb=64.0 cpu_pct=5.0 cpu_s=123.4 threads=42 conns=7 up_mb=10.0 down_mb=20.0 ctx_sw=999 uptime_s=3600"
        );
    }

    #[test]
    fn clash_version_uses_build_injection() {
        assert_eq!(clash_version_string("1.2.3"), "sing-box 1.2.3");
        assert_eq!(
            clash_version_string("v1.2.3-beta.1"),
            "sing-box 1.2.3-beta.1"
        );
        assert_eq!(clash_version_string(" 0.1.0 "), "sing-box 0.1.0");
        // The compiled-in value is the build injection (crate
        // version unless SING_BOX_VERSION was set), never the
        // hard-coded official baseline.
        let version = clash_version();
        assert!(version.starts_with("sing-box "), "{version}");
        assert_ne!(version, "sing-box 1.15.0-beta.4");
    }

    #[test]
    fn go_version_label_states_rust_build() {
        // E14: never a fabricated Go version and never the
        // bare "rust" placeholder; the build rustc is named.
        assert_eq!(
            go_version_label("1.85.0"),
            "none (Rust build, rustc 1.85.0)"
        );
        let label = build_go_version_label();
        assert!(label.starts_with("none (Rust build, rustc "), "{label}");
        assert_ne!(label, "rust");
        assert!(!label.starts_with("go1"), "{label}");
    }
}
