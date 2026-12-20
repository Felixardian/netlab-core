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

/// net/http/pprof equivalents: index and cmdline are real;
/// Go profile formats (heap/goroutine/profile/trace/symbol)
/// have no Rust equivalent and answer 501 explicitly.
pub(crate) fn pprof_response(name: &str) -> (u16, &'static str, Vec<u8>) {
    match name {
        "" => (
            200,
            "text/html; charset=utf-8",
            b"<!DOCTYPE html>\n<html><head><title>/debug/pprof/</title></head><body>\n/debug/pprof/\n<br>\nTypes of profiles available:\n<table>\n<tr><td>cmdline</td></tr>\n</table>\n<p>Go pprof profile formats are not available in this Rust kernel; heap/goroutine/profile/trace/symbol return 501.</p>\n</body></html>\n".to_vec(),
        ),
        "cmdline" => {
            let args: Vec<String> = std::env::args().collect();
            (200, "text/plain; charset=utf-8", args.join("\x00").into_bytes())
        }
        "allocs" | "block" | "goroutine" | "heap" | "mutex" | "threadcreate" | "profile"
        | "symbol" | "trace" => (
            501,
            "text/plain; charset=utf-8",
            format!("pprof profile {name} is not available in this Rust kernel\n").into_bytes(),
        ),
        _ => (
            404,
            "text/plain; charset=utf-8",
            b"404 page not found\n".to_vec(),
        ),
    }
}
