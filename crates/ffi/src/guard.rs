// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// Run `body`, converting panics into SBFFI_ERROR (no unwind
/// across the C boundary).
/// Install (once) a panic hook appending panic location/message/
/// backtrace to `crash.log` in the process working directory (the
/// host sets it to the app working path). The SBR crash page
/// archives it after a native crash; without it a kernel panic on
/// a worker thread leaves no trace on device.
pub(crate) fn install_crash_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            use std::io::Write;
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown".to_string());
            let message = info
                .payload()
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| info.payload().downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic payload".to_string());
            let backtrace = std::backtrace::Backtrace::force_capture();
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("crash.log")
            {
                let _ = writeln!(file, "panic at {location}: {message}\n{backtrace}\n---");
            }
            previous(info);
        }));
    });
}

pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string())
}

pub(crate) fn guard(err_out: *mut *mut c_char, body: impl FnOnce() -> i32) -> i32 {
    install_crash_hook();
    adapter::register_config_parser(|input| option::parse(input).map_err(|e| e.to_string()));
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(code) => code,
        // Surface the payload: a bare "internal panic" left the
        // emulator anytls reload failure undiagnosable from logs.
        Err(payload) => fail(
            err_out,
            SBFFI_ERROR,
            format!(
                "internal panic in sing-box ffi: {}",
                panic_message(&*payload)
            ),
        ),
    }
}
