// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- process figures (Go runtime equivalents) ----

/// Resident set size for observability status/metrics and
/// debug /debug/memory (VmRSS on Linux, 0 elsewhere).
pub(crate) fn process_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status")
            .map(|status| status_field_bytes(&status, "VmRSS:"))
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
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
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status")
            .map(|status| clash_memory_inuse_from_status(&status))
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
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
    #[cfg(target_os = "linux")]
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
    #[cfg(not(target_os = "linux"))]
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
    #[cfg(target_os = "linux")]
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
    #[cfg(not(target_os = "linux"))]
    {
        process_memory_bytes()
    }
}

/// OS thread count (NumGoroutine equivalent).
pub(crate) fn process_thread_count() -> u64 {
    #[cfg(target_os = "linux")]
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
    #[cfg(not(target_os = "linux"))]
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
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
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
