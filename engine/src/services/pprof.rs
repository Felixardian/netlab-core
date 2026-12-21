// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// sing common/byteformats FormatMemoryBytes.
pub(crate) fn format_memory_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// net/http/pprof approximations (E13). This Rust kernel
/// has no Go runtime, no allocation-site tracking and no
/// goroutine stacks, so the named profiles are built from
/// process figures (RSS/anon RSS, OS thread list) in the
/// real pprof wire formats — protobuf `Profile` by
/// default, legacy text with `debug=1` (goroutine also
/// `debug=2`, the runtime.Stack shape) — with the
/// approximation stated in the profile comment / text
/// header instead of fabricated stacks. CPU `profile`
/// and execution `trace` have no honest approximation
/// here and answer 501 explicitly.
pub(crate) fn pprof_response(
    method: &str,
    name: &str,
    query: &HashMap<String, String>,
    body: &[u8],
) -> (u16, &'static str, Vec<u8>) {
    let debug: i64 = query.get("debug").and_then(|v| v.parse().ok()).unwrap_or(0);
    match name {
        "" => (200, "text/html; charset=utf-8", pprof_index()),
        "cmdline" => {
            let args: Vec<String> = std::env::args().collect();
            (200, "text/plain; charset=utf-8", args.join("\x00").into_bytes())
        }
        "symbol" => pprof_symbol(method, body),
        "heap" | "allocs" => {
            if debug >= 1 {
                (200, "text/plain; charset=utf-8", heap_profile_text())
            } else {
                (200, "application/octet-stream", heap_profile_proto(name))
            }
        }
        "goroutine" | "threadcreate" => match debug {
            1 => (200, "text/plain; charset=utf-8", goroutine_profile_text()),
            2 => (200, "text/plain; charset=utf-8", goroutine_stack_text()),
            _ => (
                200,
                "application/octet-stream",
                count_profile_proto(name, process_thread_count()),
            ),
        },
        // Go block/mutex profiles are empty unless
        // SetBlockProfileRate/SetMutexProfileFraction ran;
        // the honest equivalent is a zero-sample profile.
        "block" | "mutex" => {
            if debug >= 1 {
                (
                    200,
                    "text/plain; charset=utf-8",
                    format!(
                        "{name} profile: total 0\n# approximation: no Go runtime contention profiling in this Rust kernel\n"
                    )
                    .into_bytes(),
                )
            } else {
                (200, "application/octet-stream", count_profile_proto(name, 0))
            }
        }
        "profile" | "trace" => (
            501,
            "text/plain; charset=utf-8",
            format!(
                "pprof {name} is not available in this Rust kernel (no CPU sampling / execution tracer); heap/goroutine/threadcreate/block/mutex approximations are served instead\n"
            )
            .into_bytes(),
        ),
        _ => (
            404,
            "text/plain; charset=utf-8",
            b"404 page not found\n".to_vec(),
        ),
    }
}

fn pprof_index() -> Vec<u8> {
    let threads = process_thread_count();
    format!(
        "<!DOCTYPE html>\n<html><head><title>/debug/pprof/</title></head><body>\n/debug/pprof/\n<br>\nTypes of profiles available:\n<table>\n<tr><td>{threads}</td><td><a href=\"goroutine?debug=1\">goroutine</a></td></tr>\n<tr><td>0</td><td><a href=\"block?debug=1\">block</a></td></tr>\n<tr><td>0</td><td><a href=\"mutex?debug=1\">mutex</a></td></tr>\n<tr><td>{threads}</td><td><a href=\"threadcreate?debug=1\">threadcreate</a></td></tr>\n<tr><td>cmdline</td></tr>\n<tr><td>profile</td></tr>\n<tr><td>symbol</td></tr>\n<tr><td>trace</td></tr>\n<tr><td>heap</td></tr>\n<tr><td>allocs</td></tr>\n</table>\n<p>Approximations from process figures (this Rust kernel has no Go runtime, allocation sites, or goroutine stacks); profile/trace return 501.</p>\n</body></html>\n"
    )
    .into_bytes()
}

/// net/http/pprof Symbol: GET reports the symbol count,
/// POST resolves `0x...` addresses (form field or raw
/// body). No symbol table is consulted here, so addresses
/// resolve to an empty name rather than a fabricated one.
fn pprof_symbol(method: &str, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
    if method != "POST" {
        return (
            200,
            "text/plain; charset=utf-8",
            b"NumSymbols: 0\n".to_vec(),
        );
    }
    let text = String::from_utf8_lossy(body);
    let mut out = String::new();
    for token in text.split(|c: char| c == '+' || c.is_whitespace() || c == '&' || c == '=') {
        let token = token.trim();
        if token.starts_with("0x") || token.starts_with("0X") {
            out.push_str(&format!("{token}\t\n"));
        }
    }
    (200, "text/plain; charset=utf-8", out.into_bytes())
}

/// (tid, name, state) per OS thread from /proc/self/task
/// (Linux/Android); empty elsewhere.
fn thread_list() -> Vec<(u64, String, String)> {
    let mut threads = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            let Ok(tid) = entry.file_name().to_string_lossy().parse::<u64>() else {
                continue;
            };
            let name = std::fs::read_to_string(entry.path().join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let state = std::fs::read_to_string(entry.path().join("stat"))
                .ok()
                .and_then(|stat| {
                    stat.rsplit_once(") ")
                        .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_string))
                })
                .unwrap_or_default();
            threads.push((tid, name, state));
        }
    }
    threads.sort();
    threads
}

fn goroutine_profile_text() -> Vec<u8> {
    let threads = thread_list();
    let total = if threads.is_empty() {
        process_thread_count()
    } else {
        threads.len() as u64
    };
    let mut out = format!(
        "goroutine profile: total {total}\n# approximation: OS threads, no goroutine stacks in this Rust kernel\n"
    );
    for (tid, name, state) in &threads {
        out.push_str(&format!(
            "1 @ 0x0\n#\t0x0\tthread {name} (tid {tid}, state {state})\n\n"
        ));
    }
    out.into_bytes()
}

fn goroutine_stack_text() -> Vec<u8> {
    let threads = thread_list();
    let mut out = String::from(
        "# approximation: OS threads in runtime.Stack shape, no goroutine stacks in this Rust kernel\n",
    );
    for (tid, name, state) in &threads {
        out.push_str(&format!(
            "goroutine {tid} [{state}]:\nthread {name} (tid {tid})\n\n"
        ));
    }
    if threads.is_empty() {
        out.push_str(&format!(
            "goroutine profile: total {}\n",
            process_thread_count()
        ));
    }
    out.into_bytes()
}

/// Legacy Go heap profile text (debug=1), one synthetic
/// allocation site carrying the process figures.
fn heap_profile_text() -> Vec<u8> {
    let inuse = clash_memory_inuse_bytes();
    let rss = process_memory_bytes();
    format!(
        "heap profile: 1: {inuse} [1: {inuse}] @ heap/1048576\n1: {inuse} [1: {inuse}] @ 0x0\n#\t0x0\trust-kernel process (no allocation-site tracking; inuse = anonymous RSS, rss = {rss})\n\n# runtime.MemStats\n# Alloc = {inuse}\n# TotalAlloc = {inuse}\n# Sys = {rss}\n# NumGC = 0\n# approximation: process figures, not Go heap objects; TotalAlloc is a lower bound\n"
    )
    .into_bytes()
}

// ---- pprof protobuf Profile encoding (profile.proto) ----
// Hand-rolled varint encoding; field numbers: sample_type
// 1, sample 2, mapping 3, location 4, function 5,
// string_table 6, time_nanos 9, period_type 11, period
// 12, comment 13, default_sample_type 14.

fn pb_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn pb_field(out: &mut Vec<u8>, number: u64, wire: u64) {
    pb_varint(out, (number << 3) | wire);
}

fn pb_int(out: &mut Vec<u8>, number: u64, value: u64) {
    pb_field(out, number, 0);
    pb_varint(out, value);
}

fn pb_bytes(out: &mut Vec<u8>, number: u64, bytes: &[u8]) {
    pb_field(out, number, 2);
    pb_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn pb_message(out: &mut Vec<u8>, number: u64, body: &[u8]) {
    pb_bytes(out, number, body);
}

struct StringTable {
    strings: Vec<String>,
}

impl StringTable {
    fn new() -> Self {
        Self {
            strings: vec![String::new()],
        }
    }
    fn intern(&mut self, value: &str) -> u64 {
        if let Some(index) = self.strings.iter().position(|s| s == value) {
            return index as u64;
        }
        self.strings.push(value.to_string());
        (self.strings.len() - 1) as u64
    }
}

fn value_type(table: &mut StringTable, kind: &str, unit: &str) -> Vec<u8> {
    let mut body = Vec::new();
    let kind = table.intern(kind);
    let unit = table.intern(unit);
    pb_int(&mut body, 1, kind);
    pb_int(&mut body, 2, unit);
    body
}

/// Shared profile skeleton: one mapping (the executable),
/// one function/location (the synthetic process site),
/// one sample with `values`, and the approximation
/// comment. `sample_types` are (kind, unit) pairs.
fn profile_proto(
    sample_types: &[(&str, &str)],
    values: &[u64],
    default_sample_type: &str,
    comment: &str,
) -> Vec<u8> {
    let mut table = StringTable::new();
    let mut out = Vec::new();
    for (kind, unit) in sample_types {
        let body = value_type(&mut table, kind, unit);
        pb_message(&mut out, 1, &body);
    }
    // Sample: value=2 (packed int64), location_id=1.
    let mut sample = Vec::new();
    pb_int(&mut sample, 1, 1);
    let mut packed = Vec::new();
    for value in values {
        pb_varint(&mut packed, *value);
    }
    pb_bytes(&mut sample, 2, &packed);
    pb_message(&mut out, 2, &sample);
    // Mapping: id=1, filename=4.
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut mapping = Vec::new();
    pb_int(&mut mapping, 1, 1);
    let filename = table.intern(&exe);
    pb_int(&mut mapping, 4, filename);
    pb_message(&mut out, 3, &mapping);
    // Location: id=1, mapping_id=2, line=4 {function_id=1}.
    let mut line = Vec::new();
    pb_int(&mut line, 1, 1);
    let mut location = Vec::new();
    pb_int(&mut location, 1, 1);
    pb_int(&mut location, 2, 1);
    pb_message(&mut location, 4, &line);
    pb_message(&mut out, 4, &location);
    // Function: id=1, name=2, system_name=3, filename=4.
    let mut function = Vec::new();
    pb_int(&mut function, 1, 1);
    let name = table.intern("rust-kernel process (no allocation-site tracking)");
    pb_int(&mut function, 2, name);
    pb_int(&mut function, 3, name);
    let filename = table.intern(&exe);
    pb_int(&mut function, 4, filename);
    pb_message(&mut out, 5, &function);
    let comment_index = table.intern(comment);
    let default_index = table.intern(default_sample_type);
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    pb_int(&mut out, 9, now_nanos);
    pb_int(&mut out, 13, comment_index);
    pb_int(&mut out, 14, default_index);
    for string in &table.strings {
        pb_bytes(&mut out, 6, string.as_bytes());
    }
    out
}

fn heap_profile_proto(name: &str) -> Vec<u8> {
    let inuse = clash_memory_inuse_bytes();
    profile_proto(
        &[
            ("alloc_objects", "count"),
            ("alloc_space", "bytes"),
            ("inuse_objects", "count"),
            ("inuse_space", "bytes"),
        ],
        &[1, inuse, 1, inuse],
        if name == "allocs" {
            "alloc_space"
        } else {
            "inuse_space"
        },
        "approximation: process figures (inuse_space = anonymous RSS), not Go heap objects; alloc_space is a lower bound; no allocation sites in this Rust kernel",
    )
}

fn count_profile_proto(name: &str, count: u64) -> Vec<u8> {
    let (kind, comment) = match name {
        "goroutine" => (
            "goroutine",
            "approximation: OS thread count, no goroutines in this Rust kernel",
        ),
        "threadcreate" => (
            "threadcreate",
            "approximation: current OS thread count, not cumulative creations",
        ),
        "block" => (
            "contentions",
            "approximation: no Go runtime contention profiling in this Rust kernel",
        ),
        _ => (
            "contentions",
            "approximation: no Go runtime mutex profiling in this Rust kernel",
        ),
    };
    profile_proto(&[(kind, "count")], &[count], kind, comment)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal protobuf field walk: (number, wire, value
    /// or length-delimited bytes).
    fn fields(data: &[u8]) -> Vec<(u64, u64, Vec<u8>)> {
        let mut out = Vec::new();
        let mut at = 0;
        let read_varint = |data: &[u8], at: &mut usize| -> u64 {
            let mut value = 0u64;
            let mut shift = 0;
            loop {
                let byte = data[*at];
                *at += 1;
                value |= u64::from(byte & 0x7f) << shift;
                if byte & 0x80 == 0 {
                    return value;
                }
                shift += 7;
            }
        };
        while at < data.len() {
            let tag = read_varint(data, &mut at);
            let (number, wire) = (tag >> 3, tag & 7);
            let value = match wire {
                0 => read_varint(data, &mut at).to_le_bytes().to_vec(),
                2 => {
                    let len = read_varint(data, &mut at) as usize;
                    let bytes = data[at..at + len].to_vec();
                    at += len;
                    bytes
                }
                _ => panic!("unexpected wire type {wire}"),
            };
            out.push((number, wire, value));
        }
        out
    }

    #[test]
    fn heap_profile_is_pprof_protobuf_with_disclaimer() {
        let (status, _, body) = pprof_response("GET", "heap", &HashMap::new(), &[]);
        assert_eq!(status, 200);
        let top = fields(&body);
        // 4 sample types, 1 sample, comment present.
        assert_eq!(top.iter().filter(|f| f.0 == 1).count(), 4);
        assert_eq!(top.iter().filter(|f| f.0 == 2).count(), 1);
        assert!(top.iter().any(|f| f.0 == 13));
        let strings: Vec<String> = top
            .iter()
            .filter(|f| f.0 == 6)
            .map(|f| String::from_utf8_lossy(&f.2).into_owned())
            .collect();
        assert!(strings.iter().any(|s| s == "inuse_space"), "{strings:?}");
        assert!(
            strings.iter().any(|s| s.contains("approximation")),
            "{strings:?}"
        );
        // debug=1 legacy text.
        let query = HashMap::from([("debug".to_string(), "1".to_string())]);
        let (status, _, body) = pprof_response("GET", "heap", &query, &[]);
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).starts_with("heap profile:"));
    }

    #[test]
    fn goroutine_and_unsupported_profiles() {
        let query = HashMap::from([("debug".to_string(), "1".to_string())]);
        let (status, _, body) = pprof_response("GET", "goroutine", &query, &[]);
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).starts_with("goroutine profile: total"));
        for name in ["profile", "trace"] {
            let (status, _, body) = pprof_response("GET", name, &HashMap::new(), &[]);
            assert_eq!(status, 501, "{name}");
            assert!(String::from_utf8_lossy(&body).contains("not available"));
        }
        let (status, _, body) = pprof_response("GET", "symbol", &HashMap::new(), &[]);
        assert_eq!(status, 200);
        assert_eq!(body, b"NumSymbols: 0\n");
        let (status, _, body) = pprof_response("POST", "symbol", &HashMap::new(), b"0x1234+0x5678");
        assert_eq!(status, 200);
        assert_eq!(String::from_utf8_lossy(&body), "0x1234\t\n0x5678\t\n");
    }
}
